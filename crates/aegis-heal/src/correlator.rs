use std::collections::HashMap;
use std::sync::Arc;

use aegis_core::{AegisConfig, AnomalySignal, Clock, IncidentSeverity, Result};
use aegis_store::AegisStore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelatorOutcome {
    /// Signal suppressed by maintenance window, snooze, or `[Mark Normal]`.
    Suppressed(String),
    /// Signal grouped into an already-open correlation window (prevents alert storms).
    Deduplicated { active_incident_id: Option<String> },
    /// Low/Medium candidate waiting for debounce confirmation.
    Debouncing,
    /// Confirmed incident ready to open and capture forensics.
    Confirmed,
}

#[derive(Debug, Clone)]
struct CorrelationEntry {
    window_started_at: i64,
    last_seen_at: i64,
    hit_count: u32,
    incident_opened: bool,
    incident_id: Option<String>,
}

/// Groups bursty signals within `correlation_window_secs` to prevent alert storms,
/// enforces debounce for low-severity blips, and checks maintenance/snooze/suppression.
pub struct IncidentCorrelator {
    config: AegisConfig,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    debounce_min_hits_low: u32,
    windows: HashMap<String, CorrelationEntry>,
}

impl IncidentCorrelator {
    pub fn new(config: AegisConfig, store: AegisStore, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            store,
            clock,
            debounce_min_hits_low: 2,
            windows: HashMap::new(),
        }
    }

    pub fn evaluate(&mut self, signal: &AnomalySignal) -> Result<CorrelatorOutcome> {
        let now_secs = self.clock.now_unix_secs();

        if let Some(win_name) = self
            .config
            .is_in_maintenance(self.clock.now_utc(), &signal.target)
        {
            return Ok(CorrelatorOutcome::Suppressed(format!(
                "maintenance window '{win_name}'"
            )));
        }
        if self.store.is_snoozed(&signal.target, now_secs)? {
            return Ok(CorrelatorOutcome::Suppressed("active snooze".into()));
        }
        if self.store.is_pattern_suppressed(
            &signal.target,
            signal.detector.as_str(),
            &signal.pattern_hash,
            now_secs,
        )? {
            return Ok(CorrelatorOutcome::Suppressed("suppressed pattern".into()));
        }

        let window_secs = self.config.detectors.correlation_window_secs as i64;
        // Evict stale correlation windows.
        self.windows
            .retain(|_, entry| now_secs - entry.last_seen_at <= window_secs);

        let key = format!(
            "{}:{}:{}",
            signal.target,
            signal.detector.as_str(),
            signal.pattern_hash
        );

        let entry = self.windows.entry(key).or_insert_with(|| CorrelationEntry {
            window_started_at: now_secs,
            last_seen_at: now_secs,
            hit_count: 0,
            incident_opened: false,
            incident_id: None,
        });

        if now_secs - entry.window_started_at > window_secs {
            entry.window_started_at = now_secs;
            entry.hit_count = 0;
            entry.incident_opened = false;
            entry.incident_id = None;
        }

        entry.last_seen_at = now_secs;
        entry.hit_count += 1;

        if entry.incident_opened {
            return Ok(CorrelatorOutcome::Deduplicated {
                active_incident_id: entry.incident_id.clone(),
            });
        }

        // Low-severity candidates require debounce confirmation; Medium/High/Critical confirm immediately.
        if signal.severity == IncidentSeverity::Low && entry.hit_count < self.debounce_min_hits_low
        {
            return Ok(CorrelatorOutcome::Debouncing);
        }

        entry.incident_opened = true;
        Ok(CorrelatorOutcome::Confirmed)
    }

    pub fn attach_incident_id(&mut self, signal: &AnomalySignal, incident_id: String) {
        let key = format!(
            "{}:{}:{}",
            signal.target,
            signal.detector.as_str(),
            signal.pattern_hash
        );
        if let Some(entry) = self.windows.get_mut(&key) {
            entry.incident_id = Some(incident_id);
        }
    }

    pub fn clear_target(&mut self, target: &str) {
        let prefix = format!("{target}:");
        self.windows.retain(|k, _| !k.starts_with(&prefix));
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, MockClock};

    use super::*;

    fn test_signal(severity: IncidentSeverity) -> AnomalySignal {
        AnomalySignal {
            timestamp_secs: 1_700_000_000,
            target: "api".into(),
            detector: DetectorKind::LogBurst,
            severity,
            score: 6.0,
            pattern_hash: "abc123".into(),
            summary: "burst".into(),
            evidence: vec![],
        }
    }

    #[test]
    fn deduplicates_alert_storm_within_correlation_window() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let cfg = AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps"
db_path = ":memory:"

[detectors]
correlation_window_secs = 30
"#,
        )
        .unwrap();

        let mut corr = IncidentCorrelator::new(cfg, store, clock.clone());
        let sig = test_signal(IncidentSeverity::High);

        assert_eq!(corr.evaluate(&sig).unwrap(), CorrelatorOutcome::Confirmed);
        corr.attach_incident_id(&sig, "inc-1".into());

        // Subsequent identical signals within 30s are deduplicated.
        clock.advance_secs(10);
        assert_eq!(
            corr.evaluate(&sig).unwrap(),
            CorrelatorOutcome::Deduplicated {
                active_incident_id: Some("inc-1".into())
            }
        );

        // After correlation window elapses, a new incident can open.
        clock.advance_secs(31);
        assert_eq!(corr.evaluate(&sig).unwrap(), CorrelatorOutcome::Confirmed);
    }

    #[test]
    fn debounces_low_severity_candidate_signals() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let cfg = AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps"
db_path = ":memory:"
"#,
        )
        .unwrap();

        let mut corr = IncidentCorrelator::new(cfg, store, clock);
        let sig = test_signal(IncidentSeverity::Low);

        assert_eq!(corr.evaluate(&sig).unwrap(), CorrelatorOutcome::Debouncing);
        assert_eq!(corr.evaluate(&sig).unwrap(), CorrelatorOutcome::Confirmed);
    }
}
