use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IdleGateConfig {
    pub window_start_hhmm: String,
    pub window_end_hhmm: String,
    pub min_idle_secs: u64,
}

impl Default for IdleGateConfig {
    fn default() -> Self {
        Self {
            window_start_hhmm: "03:00".to_string(),
            window_end_hhmm: "05:00".to_string(),
            min_idle_secs: 120,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IdleGateInput {
    pub active_streams: usize,
    pub idle_for_secs: u64,
    pub config_tx_active: bool,
    pub now_hhmm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum IdleGateDecision {
    Allowed,
    Deferred { reasons: Vec<String> },
}

pub fn parse_hhmm(raw: &str) -> Result<u16> {
    let trimmed = raw.trim();
    let Some((hh_str, mm_str)) = trimmed.split_once(':') else {
        bail!("invalid HH:MM time '{raw}'");
    };
    if hh_str.len() != 2
        || mm_str.len() != 2
        || !hh_str.bytes().all(|b| b.is_ascii_digit())
        || !mm_str.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("time '{raw}' must use zero-padded HH:MM format");
    }
    let hh: u16 = hh_str
        .parse()
        .with_context(|| format!("invalid hour in '{raw}'"))?;
    let mm: u16 = mm_str
        .parse()
        .with_context(|| format!("invalid minute in '{raw}'"))?;
    if hh > 23 || mm > 59 {
        bail!("time '{raw}' out of range (00:00..=23:59)");
    }
    Ok(hh * 60 + mm)
}

pub fn is_within_idle_window(now_min: u16, start_min: u16, end_min: u16) -> bool {
    if start_min == end_min {
        true
    } else if start_min < end_min {
        now_min >= start_min && now_min < end_min
    } else {
        now_min >= start_min || now_min < end_min
    }
}

pub fn evaluate_idle_gate(cfg: &IdleGateConfig, input: &IdleGateInput) -> Result<IdleGateDecision> {
    let start_min = parse_hhmm(&cfg.window_start_hhmm)?;
    let end_min = parse_hhmm(&cfg.window_end_hhmm)?;
    let now_min = parse_hhmm(&input.now_hhmm)?;

    let mut reasons = Vec::new();
    if input.active_streams > 0 {
        reasons.push(format!(
            "active_streams={} (must be 0)",
            input.active_streams
        ));
    }
    if input.config_tx_active {
        reasons.push("config_transaction_active".to_string());
    }
    if input.idle_for_secs < cfg.min_idle_secs {
        reasons.push(format!(
            "idle_for_secs={} < min_idle_secs={}",
            input.idle_for_secs, cfg.min_idle_secs
        ));
    }
    if !is_within_idle_window(now_min, start_min, end_min) {
        reasons.push(format!(
            "outside_idle_window({}..{}, now={})",
            cfg.window_start_hhmm, cfg.window_end_hhmm, input.now_hhmm
        ));
    }

    if reasons.is_empty() {
        Ok(IdleGateDecision::Allowed)
    } else {
        Ok(IdleGateDecision::Deferred { reasons })
    }
}
