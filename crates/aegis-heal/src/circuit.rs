use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use aegis_core::Clock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitDecision {
    Allowed,
    InCooldown {
        remaining_secs: i64,
    },
    CircuitOpen {
        attempts_in_window: u32,
        max_retries: u32,
    },
}

#[derive(Debug, Default)]
struct TargetCircuitState {
    attempt_timestamps: VecDeque<i64>,
    cooldown_until: Option<i64>,
}

/// Deterministic per-target circuit breaker and cooldown guard backed by `Clock`.
pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    targets: HashMap<String, TargetCircuitState>,
}

impl CircuitBreaker {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            targets: HashMap::new(),
        }
    }

    pub fn check_allowed(
        &mut self,
        target: &str,
        max_retries: u32,
        window_secs: u64,
    ) -> CircuitDecision {
        let now = self.clock.now_unix_secs();
        let state = self.targets.entry(target.to_string()).or_default();

        // Prune attempts outside the sliding circuit window.
        let cutoff = now.saturating_sub(window_secs as i64);
        while state
            .attempt_timestamps
            .front()
            .is_some_and(|&ts| ts <= cutoff)
        {
            state.attempt_timestamps.pop_front();
        }

        let attempts = state.attempt_timestamps.len() as u32;
        if attempts >= max_retries {
            return CircuitDecision::CircuitOpen {
                attempts_in_window: attempts,
                max_retries,
            };
        }

        if let Some(until) = state.cooldown_until {
            if now < until {
                return CircuitDecision::InCooldown {
                    remaining_secs: until - now,
                };
            }
            state.cooldown_until = None;
        }

        CircuitDecision::Allowed
    }

    /// Records a healing execution attempt and returns total attempts in the window.
    pub fn record_attempt(&mut self, target: &str, window_secs: u64) -> u32 {
        let now = self.clock.now_unix_secs();
        let state = self.targets.entry(target.to_string()).or_default();
        let cutoff = now.saturating_sub(window_secs as i64);
        while state
            .attempt_timestamps
            .front()
            .is_some_and(|&ts| ts <= cutoff)
        {
            state.attempt_timestamps.pop_front();
        }
        state.attempt_timestamps.push_back(now);
        state.attempt_timestamps.len() as u32
    }

    pub fn enter_cooldown(&mut self, target: &str, cooldown_secs: u64) {
        let now = self.clock.now_unix_secs();
        let state = self.targets.entry(target.to_string()).or_default();
        state.cooldown_until = Some(now.saturating_add(cooldown_secs as i64));
    }

    pub fn is_cooldown_elapsed(&self, target: &str) -> bool {
        let now = self.clock.now_unix_secs();
        match self.targets.get(target).and_then(|s| s.cooldown_until) {
            Some(until) => now >= until,
            None => true,
        }
    }

    pub fn reset_target(&mut self, target: &str) {
        self.targets.remove(target);
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::MockClock;

    use super::*;

    #[test]
    fn trips_circuit_breaker_on_third_retry_within_window_and_recovers_after_window() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let mut cb = CircuitBreaker::new(clock.clone());

        assert_eq!(
            cb.check_allowed("crashloop", 2, 900),
            CircuitDecision::Allowed
        );
        assert_eq!(cb.record_attempt("crashloop", 900), 1);
        cb.enter_cooldown("crashloop", 60);

        // Blocked during cooldown.
        assert_eq!(
            cb.check_allowed("crashloop", 2, 900),
            CircuitDecision::InCooldown { remaining_secs: 60 }
        );

        // Cooldown expires -> retry #2 allowed.
        clock.advance_secs(60);
        assert_eq!(
            cb.check_allowed("crashloop", 2, 900),
            CircuitDecision::Allowed
        );
        assert_eq!(cb.record_attempt("crashloop", 900), 2);
        cb.enter_cooldown("crashloop", 60);

        // Retry #3 inside 900s window trips circuit breaker!
        clock.advance_secs(60);
        assert_eq!(
            cb.check_allowed("crashloop", 2, 900),
            CircuitDecision::CircuitOpen {
                attempts_in_window: 2,
                max_retries: 2,
            }
        );

        // After 900s window passes, circuit closes again.
        clock.advance_secs(901);
        assert_eq!(
            cb.check_allowed("crashloop", 2, 900),
            CircuitDecision::Allowed
        );
    }
}
