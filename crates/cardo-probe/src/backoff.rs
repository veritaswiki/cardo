//! Exponential backoff state machine preventing hub reconnect storms.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct BackoffState {
    base_secs: u64,
    max_secs: u64,
    consecutive_failures: u32,
}

impl BackoffState {
    pub fn new(base_secs: u64, max_secs: u64) -> Self {
        let base = base_secs.max(5);
        Self {
            base_secs: base,
            max_secs: max_secs.max(base),
            consecutive_failures: 0,
        }
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn on_success(&mut self) -> Duration {
        self.consecutive_failures = 0;
        Duration::from_secs(self.base_secs)
    }

    pub fn on_failure(&mut self) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures - 1).min(10);
        let delay = self
            .base_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_secs);
        Duration::from_secs(delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_caps_and_resets_cleanly() {
        let mut b = BackoffState::new(15, 120);
        assert_eq!(b.on_failure().as_secs(), 15);
        assert_eq!(b.on_failure().as_secs(), 30);
        assert_eq!(b.on_failure().as_secs(), 60);
        assert_eq!(b.on_failure().as_secs(), 120);
        assert_eq!(b.on_failure().as_secs(), 120);
        assert_eq!(b.on_success().as_secs(), 15);
        assert_eq!(b.consecutive_failures(), 0);
    }
}
