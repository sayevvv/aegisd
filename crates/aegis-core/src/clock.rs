use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, TimeZone, Utc};

/// Abstraction over wall-clock time so all timers, cooldowns, windows, and TTLs
/// can be tested deterministically without sleeping.
pub trait Clock: Send + Sync {
    fn now_unix_millis(&self) -> i64;

    fn now_unix_secs(&self) -> i64 {
        self.now_unix_millis().div_euclid(1_000)
    }

    fn now_utc(&self) -> DateTime<Utc> {
        Utc.timestamp_millis_opt(self.now_unix_millis())
            .single()
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("unix epoch is valid"))
    }
}

/// Production clock backed by `chrono::Utc::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_millis(&self) -> i64 {
        Utc::now().timestamp_millis()
    }
}

/// Deterministic clock for unit and integration tests.
#[derive(Debug)]
pub struct MockClock {
    now_ms: AtomicI64,
}

impl MockClock {
    pub fn new(unix_secs: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(unix_secs.saturating_mul(1_000)),
        }
    }

    pub fn from_millis(unix_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(unix_ms),
        }
    }

    pub fn advance_secs(&self, secs: i64) {
        self.now_ms
            .fetch_add(secs.saturating_mul(1_000), Ordering::SeqCst);
    }

    pub fn advance_millis(&self, millis: i64) {
        self.now_ms.fetch_add(millis, Ordering::SeqCst);
    }

    pub fn set_unix_secs(&self, unix_secs: i64) {
        self.now_ms
            .store(unix_secs.saturating_mul(1_000), Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_unix_millis(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_clock_advances_deterministically() {
        let clock = MockClock::new(1_700_000_000);
        assert_eq!(clock.now_unix_secs(), 1_700_000_000);
        assert_eq!(clock.now_unix_millis(), 1_700_000_000_000);

        clock.advance_secs(45);
        assert_eq!(clock.now_unix_secs(), 1_700_000_045);

        clock.advance_millis(500);
        assert_eq!(clock.now_unix_millis(), 1_700_000_045_500);
        assert_eq!(clock.now_unix_secs(), 1_700_000_045);

        clock.set_unix_secs(1_700_001_000);
        assert_eq!(clock.now_utc().timestamp(), 1_700_001_000);
    }

    #[test]
    fn system_clock_returns_positive_timestamp() {
        let clock = SystemClock;
        assert!(clock.now_unix_secs() > 1_700_000_000);
    }
}
