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
        let Some(evict_key) = spend_map
            .iter()
            .min_by(|(ka, (_, sa)), (kb, (_, sb))| sa.total_cmp(sb).then_with(|| ka.cmp(kb)))
            .map(|(k, _)| k.clone())
        else {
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
        if crate::compliance_gate::is_banned_model_id(req_alias) {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: format!("logical model alias '{req_alias}' is blocked by compliance gate"),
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
            || upstream.url.chars().any(char::is_control)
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
        if crate::compliance_gate::is_banned_model_id(&alias.upstream_model) {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: format!(
                    "upstream model for alias '{}' is blocked by compliance gate",
                    alias.alias
                ),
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

        if alias.rpm_limit.is_some() || alias.daily_budget_usd.is_some() {
            let now = Instant::now();
            let window = Duration::from_secs(RPM_WINDOW_SECS);
            let mut rpm_guard = if alias.rpm_limit.is_some() {
                let Ok(guard) = self.rpm_windows.lock() else {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::Internal,
                        http_status: 503,
                        reason: "model router RPM state unavailable".to_string(),
                    };
                };
                Some(guard)
            } else {
                None
            };

            if let (Some(limit), Some(rpm_map)) = (alias.rpm_limit, rpm_guard.as_mut()) {
                if limit == 0 {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::RateLimited,
                        http_status: 429,
                        reason: format!(
                            "rate limit exceeded ({limit} rpm) for model alias '{}'",
                            alias.alias
                        ),
                    };
                }
                if let Some(queue) = rpm_map.get_mut(&alias.alias) {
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
            }

            let today = Utc::now().date_naive();
            let mut spend_guard = if let Some(budget) = alias.daily_budget_usd {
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
                let Ok(spend_map) = self.daily_spend.lock() else {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::Internal,
                        http_status: 503,
                        reason: "model router spend state unavailable".to_string(),
                    };
                };
                let current_spend = match spend_map.get(&alias.alias) {
                    Some((date, spent)) if *date == today => *spent,
                    _ => 0.0,
                };
                if !current_spend.is_finite()
                    || current_spend + est_cost > budget + f64::EPSILON
                    || (est_cost == 0.0 && current_spend >= budget)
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
                Some(spend_map)
            } else {
                None
            };

            if let Some(spend_map) = spend_guard.as_mut() {
                prune_and_cap_spend_map(spend_map, &alias.alias, today);
                let entry = spend_map.entry(alias.alias.clone()).or_insert((today, 0.0));
                if entry.0 != today {
                    *entry = (today, 0.0);
                }
                entry.1 += est_cost;
            }

            if let Some(rpm_map) = rpm_guard.as_mut() {
                prune_and_cap_rpm_map(rpm_map, &alias.alias, now, window);
                rpm_map
                    .entry(alias.alias.clone())
                    .or_default()
                    .push_back(now);
            }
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
    use crate::snippets::AiPipeSnippetContext;
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{CardoConfig, VaultConfig};
    use cardo_core::crypto::sha256_hex;
    use cardo_core::module::{AiPipeSlot, ModuleManifest, SlotKind, VaultRefSlot};
    use std::sync::{Arc, Barrier};

    fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: format!("cardo.test.{}", slot.as_str()),
            version: "0.1.0".to_string(),
            slot,
            sha256: sha256_hex(slot.as_str().as_bytes()),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "test".to_string(),
            builtin: true,
        }
    }

    fn build_router_pipe(
        rpm_limit: Option<u32>,
        daily_budget_usd: Option<f64>,
    ) -> Arc<DefaultAiPipe> {
        let yaml = r#"
ai_pipe:
  upstreams:
    - id: "mock-model-up"
      url: "http://127.0.0.1:18080/v1"
      auth_mode: "none"
  model_aliases:
    - alias: "cardo/test-alias"
      upstream_id: "mock-model-up"
      upstream_model: "test-model-v1"
      context_window: 128000
      max_output_tokens: 4096
      enabled: true
"#;
        let mut cfg = CardoConfig::load_from_yaml_str(yaml).unwrap();
        cfg.ai_pipe.model_aliases[0].rpm_limit = rpm_limit;
        cfg.ai_pipe.model_aliases[0].daily_budget_usd = daily_budget_usd;

        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));
        let snippet_ctx = AiPipeSnippetContext::from_config(&cfg);
        Arc::new(DefaultAiPipe::new(
            test_manifest(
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
        ))
    }

    #[test]
    fn prune_and_cap_rpm_map_evicts_expired_windows_and_enforces_capacity() {
        let base = Instant::now();
        let window = Duration::from_secs(RPM_WINDOW_SECS);
        let now = base + Duration::from_secs(RPM_WINDOW_SECS + 10);

        let mut map: HashMap<String, VecDeque<Instant>> = HashMap::new();
        for i in 0..MAX_TRACKED_KEYS {
            let mut q = VecDeque::new();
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

        map.clear();
        for i in 0..MAX_TRACKED_KEYS {
            let spend = if i == 0 {
                0.01
            } else if i == MAX_TRACKED_KEYS - 1 {
                99.5
            } else {
                5.0
            };
            map.insert(format!("today-{i}"), (today, spend));
        }
        prune_and_cap_spend_map(&mut map, "incoming-overflow", today);
        assert!(!map.contains_key("today-0"));
        assert!(map.contains_key(&format!("today-{}", MAX_TRACKED_KEYS - 1)));
        map.insert("incoming-overflow".to_string(), (today, 0.1));
        assert!(map.len() <= MAX_TRACKED_KEYS);
    }

    #[test]
    fn concurrent_rpm_burst_enforces_exact_limit_without_toctou() {
        for _ in 0..10 {
            let pipe = build_router_pipe(Some(5), None);
            let barrier = Arc::new(Barrier::new(32));
            let mut handles = Vec::with_capacity(32);

            for idx in 0..32usize {
                let pipe = Arc::clone(&pipe);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    pipe.route_model(&ModelRouteRequest {
                        alias: "cardo/test-alias".to_string(),
                        effort: None,
                        principal: format!("agent-{idx}"),
                        estimated_cost_usd: None,
                    })
                }));
            }

            let mut allowed = 0usize;
            let mut rate_limited = 0usize;
            for h in handles {
                match h.join().unwrap() {
                    ModelRouteDecision::Allow { .. } => allowed += 1,
                    ModelRouteDecision::Deny {
                        err_class: ErrorClass::RateLimited,
                        http_status: 429,
                        ..
                    } => rate_limited += 1,
                    other => panic!("unexpected decision: {other:?}"),
                }
            }

            assert_eq!(allowed, 5);
            assert_eq!(rate_limited, 27);
            let recorded = pipe
                .rpm_windows
                .lock()
                .unwrap()
                .get("cardo/test-alias")
                .map(VecDeque::len)
                .unwrap_or(0);
            assert_eq!(recorded, 5);
        }
    }

    #[test]
    fn concurrent_rpm_and_budget_commits_atomically_without_phantom_spend() {
        for _ in 0..5 {
            let pipe = build_router_pipe(Some(2), Some(10.0));
            let barrier = Arc::new(Barrier::new(10));
            let mut handles = Vec::with_capacity(10);

            for idx in 0..10usize {
                let pipe = Arc::clone(&pipe);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    pipe.route_model(&ModelRouteRequest {
                        alias: "cardo/test-alias".to_string(),
                        effort: None,
                        principal: format!("agent-{idx}"),
                        estimated_cost_usd: Some(1.0),
                    })
                }));
            }

            let mut allowed = 0usize;
            let mut rate_limited = 0usize;
            for h in handles {
                match h.join().unwrap() {
                    ModelRouteDecision::Allow { .. } => allowed += 1,
                    ModelRouteDecision::Deny {
                        err_class: ErrorClass::RateLimited,
                        http_status: 429,
                        ..
                    } => rate_limited += 1,
                    other => panic!("unexpected decision: {other:?}"),
                }
            }

            assert_eq!(allowed, 2);
            assert_eq!(rate_limited, 8);
            let spent = pipe
                .daily_spend
                .lock()
                .unwrap()
                .get("cardo/test-alias")
                .map(|(_, v)| *v)
                .unwrap_or(0.0);
            assert!(
                (spent - 2.0).abs() < 1e-9,
                "expected $2.00 spend, got {spent}"
            );
        }

        let pipe = build_router_pipe(Some(10), Some(2.0));
        let barrier = Arc::new(Barrier::new(10));
        let mut handles = Vec::with_capacity(10);
        for idx in 0..10usize {
            let pipe = Arc::clone(&pipe);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                pipe.route_model(&ModelRouteRequest {
                    alias: "cardo/test-alias".to_string(),
                    effort: None,
                    principal: format!("agent-{idx}"),
                    estimated_cost_usd: Some(1.0),
                })
            }));
        }

        let mut allowed = 0usize;
        let mut budget_exceeded = 0usize;
        for h in handles {
            match h.join().unwrap() {
                ModelRouteDecision::Allow { .. } => allowed += 1,
                ModelRouteDecision::Deny {
                    err_class: ErrorClass::BudgetExceeded,
                    http_status: 429,
                    ..
                } => budget_exceeded += 1,
                other => panic!("unexpected decision: {other:?}"),
            }
        }
        assert_eq!(allowed, 2);
        assert_eq!(budget_exceeded, 8);
        let rpm_count = pipe
            .rpm_windows
            .lock()
            .unwrap()
            .get("cardo/test-alias")
            .map(VecDeque::len)
            .unwrap_or(0);
        assert_eq!(rpm_count, 2);
    }

    #[test]
    fn invalid_cost_and_budget_fail_closed_without_mutating_state() {
        let pipe = build_router_pipe(Some(5), Some(10.0));
        for bad_cost in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
            let decision = pipe.route_model(&ModelRouteRequest {
                alias: "cardo/test-alias".to_string(),
                effort: None,
                principal: "agent-1".to_string(),
                estimated_cost_usd: Some(bad_cost),
            });
            assert!(
                matches!(
                    decision,
                    ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 400,
                        ..
                    }
                ),
                "expected 400 PolicyBlocked for cost {bad_cost:?}, got {decision:?}"
            );
        }
        assert!(pipe.rpm_windows.lock().unwrap().is_empty());
        assert!(pipe.daily_spend.lock().unwrap().is_empty());

        for bad_budget in [f64::NAN, f64::INFINITY, 0.0, -1.0] {
            let p = build_router_pipe(Some(5), Some(bad_budget));
            let decision = p.route_model(&ModelRouteRequest {
                alias: "cardo/test-alias".to_string(),
                effort: None,
                principal: "agent-1".to_string(),
                estimated_cost_usd: Some(0.1),
            });
            assert!(
                matches!(
                    decision,
                    ModelRouteDecision::Deny {
                        err_class: ErrorClass::BudgetExceeded,
                        http_status: 429,
                        ..
                    }
                ),
                "expected 429 BudgetExceeded for budget {bad_budget:?}, got {decision:?}"
            );
            assert!(p.rpm_windows.lock().unwrap().is_empty());
            assert!(p.daily_spend.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn route_model_rejects_banned_carbon_alias_fail_closed() {
        let pipe = build_router_pipe(None, None);
        let decision = pipe.route_model(&ModelRouteRequest {
            alias: "gemini-4-carbon".to_string(),
            effort: None,
            principal: "agent-1".to_string(),
            estimated_cost_usd: None,
        });
        assert!(matches!(
            decision,
            ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                ..
            }
        ));
    }
}
