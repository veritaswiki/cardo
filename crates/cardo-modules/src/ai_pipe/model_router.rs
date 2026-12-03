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

        let Some(alias) = self.find_alias(&req.alias) else {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 404,
                reason: format!("unknown logical model alias '{}'", req.alias),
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
            if !eff.is_empty() {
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
                    Ok(secret) => build_upstream_auth_header(
                        upstream.auth_mode,
                        upstream.auth_header.as_deref(),
                        Some(&secret),
                    ),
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
        if let Some(limit) = alias.rpm_limit
            && let Ok(mut rpm_map) = self.rpm_windows.lock()
        {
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
        let today = Utc::now().date_naive();
        let est_cost = req
            .estimated_cost_usd
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0);
        if let Some(budget) = alias.daily_budget_usd
            && let Ok(mut spend_map) = self.daily_spend.lock()
        {
            prune_and_cap_spend_map(&mut spend_map, &alias.alias, today);
            let entry = spend_map.entry(alias.alias.clone()).or_insert((today, 0.0));
            if entry.0 != today {
                *entry = (today, 0.0);
            }
            if entry.1 + est_cost > budget + f64::EPSILON
                || (est_cost == 0.0 && entry.1 >= budget && budget > 0.0)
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
        if alias.rpm_limit.is_some()
            && let Ok(mut rpm_map) = self.rpm_windows.lock()
        {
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
