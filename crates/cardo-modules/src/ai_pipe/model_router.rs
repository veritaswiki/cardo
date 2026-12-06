//! Logical model alias routing: reasoning effort caps, 60-second sliding-window
//! RPM rate limiting, daily UTC USD spend budgets, and live `VaultRefSlot` auth injection.

use super::{DefaultAiPipe, MAX_TRACKED_KEYS, RPM_WINDOW_SECS};
use cardo_core::config::{UpstreamAuthMode, build_upstream_auth_header};
use cardo_core::model::ErrorClass;
use cardo_core::module::{Capability, ModelRouteDecision, ModelRouteRequest, SandboxGuard};
use chrono::{NaiveDate, Utc};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

fn prune_and_cap_rpm_map(
    rpm_map: &mut HashMap<String, VecDeque<Instant>>,
    incoming_key: &str,
    now: Instant,
    window: Duration,
) {
    if rpm_map.len() < MAX_TRACKED_KEYS || rpm_map.contains_key(incoming_key) {
        return;
    }
    rpm_map.retain(|_, queue| {
        while queue
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            queue.pop_front();
        }
        !queue.is_empty()
    });
    while rpm_map.len() >= MAX_TRACKED_KEYS {
        let Some(oldest_key) = rpm_map
            .iter()
            .min_by_key(|(_, q)| q.back().copied())
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        rpm_map.remove(&oldest_key);
    }
}

fn prune_and_cap_spend_map(
    spend_map: &mut HashMap<String, (NaiveDate, f64)>,
    incoming_key: &str,
    today: NaiveDate,
) {
    if spend_map.len() < MAX_TRACKED_KEYS || spend_map.contains_key(incoming_key) {
        return;
    }
    spend_map.retain(|_, (date, _)| *date == today);
    while spend_map.len() >= MAX_TRACKED_KEYS {
        let Some(evict_key) = spend_map.keys().next().cloned() else {
            break;
        };
        spend_map.remove(&evict_key);
    }
}

impl DefaultAiPipe {
    pub(super) fn route_model_impl(&self, req: &ModelRouteRequest) -> ModelRouteDecision {
        if let Err(v) = self.guard.check_capability(Capability::RouteModels) {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: v.to_string(),
            };
        }

        let req_alias = req.alias.trim();
        if req_alias.is_empty() {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 400,
                reason: "missing logical model alias".to_string(),
            };
        }

        let Some(alias) = self.find_alias(req_alias) else {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 404,
                reason: format!("unknown logical model alias '{req_alias}'"),
            };
        };

        if !alias.enabled {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: format!("logical model alias '{}' is disabled", alias.alias),
            };
        }

        // Effort policy checks
        if let Some(ref effort) = req.effort {
            let eff = effort.trim();
            if eff.is_empty() {
                if !alias.allowed_efforts.is_empty() {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 403,
                        reason: format!(
                            "empty reasoning effort is not permitted for alias '{}'",
                            alias.alias
                        ),
                    };
                }
            } else {
                if alias
                    .denied_efforts
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(eff))
                {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 403,
                        reason: format!(
                            "reasoning effort '{}' is denied for alias '{}'",
                            eff, alias.alias
                        ),
                    };
                }
                if !alias.allowed_efforts.is_empty()
                    && !alias
                        .allowed_efforts
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(eff))
                {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 403,
                        reason: format!(
                            "reasoning effort '{}' is not permitted for alias '{}'",
                            eff, alias.alias
                        ),
                    };
                }
            }
        }

        // Resolve upstream target & optional secret BEFORE mutating rate/budget counters.
        let Some(upstream) = self.find_upstream(&alias.upstream_id) else {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::ConfigInvalid,
                http_status: 500,
                reason: format!(
                    "upstream '{}' not found for alias '{}'",
                    alias.upstream_id, alias.alias
                ),
            };
        };

        let upstream_url = upstream.url.trim();
        if upstream_url.is_empty()
            || (!upstream_url.starts_with("http://") && !upstream_url.starts_with("https://"))
        {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::ConfigInvalid,
                http_status: 500,
                reason: format!(
                    "upstream '{}' has invalid url for alias '{}'",
                    upstream.id, alias.alias
                ),
            };
        }
        if alias.upstream_model.trim().is_empty() {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::ConfigInvalid,
                http_status: 500,
                reason: format!("alias '{}' has empty upstream_model", alias.alias),
            };
        }

        let auth_header = match upstream.auth_mode {
            UpstreamAuthMode::BearerInject | UpstreamAuthMode::HeaderInject => {
                let Some(ref sref) = upstream.auth_secret_ref else {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::ConfigInvalid,
                        http_status: 503,
                        reason: format!(
                            "upstream {} configured without auth_secret_ref",
                            upstream.auth_mode
                        ),
                    };
                };
                match self.vault.resolve_secret(sref) {
                    Ok(secret) => {
                        let Some(header) = build_upstream_auth_header(
                            upstream.auth_mode,
                            upstream.auth_header.as_deref(),
                            Some(&secret),
                        ) else {
                            return ModelRouteDecision::Deny {
                                err_class: ErrorClass::ConfigInvalid,
                                http_status: 503,
                                reason: format!(
                                    "upstream '{}' failed to build {} auth header",
                                    upstream.id, upstream.auth_mode
                                ),
                            };
                        };
                        Some(header)
                    }
                    Err(_) => {
                        return ModelRouteDecision::Deny {
                            err_class: ErrorClass::Internal,
                            http_status: 503,
                            reason: "upstream credential unavailable".to_string(),
                        };
                    }
                }
            }
            UpstreamAuthMode::None | UpstreamAuthMode::Passthrough => None,
        };

        // Sliding-window RPM check
        let now = Instant::now();
        let window = Duration::from_secs(RPM_WINDOW_SECS);
        if let Some(limit) = alias.rpm_limit {
            let Ok(mut rpm_map) = self.rpm_windows.lock() else {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::Internal,
                    http_status: 503,
                    reason: "model router RPM state unavailable".to_string(),
                };
            };
            prune_and_cap_rpm_map(&mut rpm_map, &alias.alias, now, window);
            let queue = rpm_map.entry(alias.alias.clone()).or_default();
            while queue
                .front()
                .is_some_and(|t| now.duration_since(*t) >= window)
            {
                queue.pop_front();
            }
            if queue.len() >= limit as usize {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::RateLimited,
                    http_status: 429,
                    reason: format!(
                        "rate limit exceeded ({limit} rpm) for model alias '{}'",
                        alias.alias
                    ),
                };
            }
        }

        // Daily UTC USD budget check
        if let Some(budget) = alias.daily_budget_usd {
            if !budget.is_finite() || budget <= 0.0 {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::BudgetExceeded,
                    http_status: 429,
                    reason: format!(
                        "daily USD budget is invalid or exhausted for model alias '{}'",
                        alias.alias
                    ),
                };
            }
            let est_cost = match req.estimated_cost_usd {
                Some(v) if !v.is_finite() || v < 0.0 => {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 400,
                        reason: format!(
                            "invalid estimated_cost_usd for model alias '{}'",
                            alias.alias
                        ),
                    };
                }
                Some(v) => v,
                None => 0.0,
            };
            let today = Utc::now().date_naive();
            let Ok(mut spend_map) = self.daily_spend.lock() else {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::Internal,
                    http_status: 503,
                    reason: "model router spend state unavailable".to_string(),
                };
            };
            prune_and_cap_spend_map(&mut spend_map, &alias.alias, today);
            let entry = spend_map.entry(alias.alias.clone()).or_insert((today, 0.0));
            if entry.0 != today {
                *entry = (today, 0.0);
            }
            if entry.1 + est_cost > budget + f64::EPSILON || (est_cost == 0.0 && entry.1 >= budget)
            {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::BudgetExceeded,
                    http_status: 429,
                    reason: format!(
                        "daily USD budget ({budget:.2}) exceeded for model alias '{}'",
                        alias.alias
                    ),
                };
            }
            entry.1 += est_cost;
        }

        // Commit RPM timestamp now that all checks succeeded
        if alias.rpm_limit.is_some() {
            let Ok(mut rpm_map) = self.rpm_windows.lock() else {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::Internal,
                    http_status: 503,
                    reason: "model router RPM state unavailable".to_string(),
                };
            };
            prune_and_cap_rpm_map(&mut rpm_map, &alias.alias, now, window);
            let queue = rpm_map.entry(alias.alias.clone()).or_default();
            queue.push_back(now);
        }

        ModelRouteDecision::Allow {
            upstream_id: upstream.id.clone(),
            upstream_url: upstream.url.clone(),
            upstream_model: alias.upstream_model.clone(),
            context_window: alias.context_window,
            max_output_tokens: alias.max_output_tokens,
            auth_header,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_and_cap_rpm_map_evicts_expired_windows_and_enforces_capacity() {
        let base = Instant::now();
        let window = Duration::from_secs(RPM_WINDOW_SECS);
        let now = base + Duration::from_secs(RPM_WINDOW_SECS + 10);

        let mut map: HashMap<String, VecDeque<Instant>> = HashMap::new();
        for i in 0..MAX_TRACKED_KEYS {
            let mut q = VecDeque::new();
            // First half are expired, second half are still active within the window
            if i < MAX_TRACKED_KEYS / 2 {
                q.push_back(base);
            } else {
                q.push_back(base + Duration::from_secs(RPM_WINDOW_SECS + 5));
            }
            map.insert(format!("alias-{i}"), q);
        }

        prune_and_cap_rpm_map(&mut map, "incoming-new", now, window);
        assert!(map.len() < MAX_TRACKED_KEYS);
        assert!(!map.contains_key("alias-0"));
        assert!(map.contains_key(&format!("alias-{}", MAX_TRACKED_KEYS - 1)));

        // Fill completely with active entries and verify hard capacity cap eviction
        map.clear();
        for i in 0..MAX_TRACKED_KEYS {
            let mut q = VecDeque::new();
            q.push_back(
                base + Duration::from_secs(RPM_WINDOW_SECS) + Duration::from_micros(i as u64 + 1),
            );
            map.insert(format!("active-{i}"), q);
        }
        prune_and_cap_rpm_map(&mut map, "incoming-overflow", now, window);
        map.entry("incoming-overflow".to_string())
            .or_default()
            .push_back(now);
        assert!(map.len() <= MAX_TRACKED_KEYS);
        assert!(!map.contains_key("active-0"));
    }

    #[test]
    fn prune_and_cap_spend_map_evicts_stale_dates_and_enforces_capacity() {
        let today = NaiveDate::from_ymd_opt(2026, 4, 15).unwrap();
        let yesterday = NaiveDate::from_ymd_opt(2026, 4, 14).unwrap();

        let mut map: HashMap<String, (NaiveDate, f64)> = HashMap::new();
        for i in 0..MAX_TRACKED_KEYS {
            let date = if i < MAX_TRACKED_KEYS / 2 {
                yesterday
            } else {
                today
            };
            map.insert(format!("alias-{i}"), (date, 1.25));
        }

        prune_and_cap_spend_map(&mut map, "incoming-new", today);
        assert!(map.len() < MAX_TRACKED_KEYS);
        assert!(!map.contains_key("alias-0"));
        assert!(map.contains_key(&format!("alias-{}", MAX_TRACKED_KEYS - 1)));

        // Fill completely with today's entries and verify hard capacity cap
        map.clear();
        for i in 0..MAX_TRACKED_KEYS {
            map.insert(format!("today-{i}"), (today, 0.5));
        }
        prune_and_cap_spend_map(&mut map, "incoming-overflow", today);
        map.insert("incoming-overflow".to_string(), (today, 0.1));
        assert!(map.len() <= MAX_TRACKED_KEYS);
    }
}
