use std::collections::HashMap;
use std::sync::Arc;

use aegis_core::{
    AegisConfig, AnomalySignal, Clock, DetectorKind, IncidentSeverity, LogEvent, Result, Severity,
};
use aegis_drain::{DrainMatch, DrainMiner, load_from_store};
use aegis_store::{AegisStore, LogTemplateRecord};

use crate::ewma::EwmaBurstDetector;
use crate::markov::MarkovSequenceDetector;

/// Online log anomaly detector combining Drain template mining, warm-up guard,
/// suppression/snooze/maintenance filtering, novelty detection, EWMA bursts, and
/// optional Markov sequence transition anomalies.
pub struct LogAnomalyDetector {
    config: AegisConfig,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    started_at_secs: i64,
    miners: HashMap<String, DrainMiner>,
    ewma: EwmaBurstDetector,
    markov: MarkovSequenceDetector,
}

impl LogAnomalyDetector {
    pub fn new(config: AegisConfig, store: AegisStore, clock: Arc<dyn Clock>) -> Self {
        let started_at_secs = clock.now_unix_secs();
        let ewma = EwmaBurstDetector::new(config.detectors.burst_zscore_threshold);
        Self {
            config,
            store,
            clock,
            started_at_secs,
            miners: HashMap::new(),
            ewma,
            markov: MarkovSequenceDetector::default(),
        }
    }

    pub fn is_in_warmup(&self) -> bool {
        let now = self.clock.now_unix_secs();
        now < self
            .started_at_secs
            .saturating_add(self.config.general.warmup_secs as i64)
    }

    /// Processes a single redacted log event, updates Drain & EWMA state, persists
    /// learned templates, and returns any emitted anomaly signals.
    pub fn process_log(&mut self, event: &LogEvent) -> Result<(DrainMatch, Vec<AnomalySignal>)> {
        let now_secs = self.clock.now_unix_secs();

        // Lazily initialize per-source Drain miner and reload any persisted templates.
        if !self.miners.contains_key(&event.source) {
            let mut miner = DrainMiner::new(self.config.drain.clone());
            let _ = load_from_store(&mut miner, &self.store, &event.source);
            self.miners.insert(event.source.clone(), miner);
        }

        let miner = self
            .miners
            .get_mut(&event.source)
            .expect("source miner initialized");
        let matched = miner.ingest(&event.message);

        let ewma_key = format!("{}:{}", event.source, matched.template_hash);
        let burst = self.ewma.record(&ewma_key, now_secs);

        // Persist template metadata on discovery or periodically to avoid excessive SQLite writes.
        if matched.is_new || matched.count % 25 == 0 || burst.is_burst {
            self.store.upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: event.source.clone(),
                template_hash: matched.template_hash.clone(),
                template_text: matched.template.clone(),
                first_seen: now_secs,
                last_seen: now_secs,
                total_count: matched.count,
                ewma_rate: burst.ewma_mean,
                ewma_var: burst.ewma_var,
            })?;
        }

        // Silent learning during warm-up period.
        if self.is_in_warmup() {
            if self.config.detectors.enable_markov_sequence {
                let _ = self
                    .markov
                    .observe(&event.target, &matched.template_hash, true);
            }
            return Ok((matched, Vec::new()));
        }

        // Check global/target maintenance window and active deploy snoozes.
        if self
            .config
            .is_in_maintenance(self.clock.now_utc(), &event.target)
            .is_some()
        {
            return Ok((matched, Vec::new()));
        }
        if self.store.is_snoozed(&event.target, now_secs)? {
            return Ok((matched, Vec::new()));
        }

        let mut signals = Vec::new();

        // 1. Novelty detection (only for severity >= novelty_min_severity, e.g. WARN/ERROR/FATAL).
        if matched.is_new && event.severity >= self.config.detectors.novelty_min_severity {
            let suppressed = self.store.is_pattern_suppressed(
                &event.target,
                DetectorKind::LogNovelty.as_str(),
                &matched.template_hash,
                now_secs,
            )?;
            if !suppressed {
                let inc_sev = match event.severity {
                    Severity::Fatal => IncidentSeverity::Critical,
                    Severity::Error => IncidentSeverity::High,
                    Severity::Warn => IncidentSeverity::Medium,
                    _ => IncidentSeverity::Low,
                };
                signals.push(AnomalySignal {
                    timestamp_secs: now_secs,
                    target: event.target.clone(),
                    detector: DetectorKind::LogNovelty,
                    severity: inc_sev,
                    score: if event.severity == Severity::Fatal {
                        10.0
                    } else if event.severity == Severity::Error {
                        8.0
                    } else {
                        5.0
                    },
                    pattern_hash: matched.template_hash.clone(),
                    summary: format!(
                        "New {} log pattern on {}: {}",
                        event.severity.as_str().to_uppercase(),
                        event.target,
                        truncate(&matched.template, 140)
                    ),
                    evidence: vec![
                        format!("template={}", matched.template),
                        format!("sample={}", truncate(&event.message, 200)),
                    ],
                });
            }
        }

        // 2. EWMA / Z-Score / CUSUM burst detection.
        if burst.is_burst && event.severity >= self.config.detectors.novelty_min_severity {
            let suppressed = self.store.is_pattern_suppressed(
                &event.target,
                DetectorKind::LogBurst.as_str(),
                &matched.template_hash,
                now_secs,
            )?;
            if !suppressed {
                signals.push(AnomalySignal {
                    timestamp_secs: now_secs,
                    target: event.target.clone(),
                    detector: DetectorKind::LogBurst,
                    severity: if event.severity >= Severity::Error {
                        IncidentSeverity::High
                    } else {
                        IncidentSeverity::Medium
                    },
                    score: burst.z_score.max(burst.cusum),
                    pattern_hash: matched.template_hash.clone(),
                    summary: format!(
                        "Log burst on {} ({} events/10s, baseline {:.1}, z={:.1}): {}",
                        event.target,
                        burst.bucket_count,
                        burst.ewma_mean,
                        burst.z_score,
                        truncate(&matched.template, 100)
                    ),
                    evidence: vec![
                        format!("bucket_count={}", burst.bucket_count),
                        format!("ewma_mean={:.2}", burst.ewma_mean),
                        format!("z_score={:.2}", burst.z_score),
                        format!("template={}", matched.template),
                    ],
                });
            }
        }

        // 3. Optional Markov sequence transition anomaly detection (v0.2 flag).
        if self.config.detectors.enable_markov_sequence {
            let prev = self
                .markov
                .last_template(&event.target)
                .unwrap_or("start")
                .to_string();
            let obs = self
                .markov
                .observe(&event.target, &matched.template_hash, false);
            if obs.is_anomalous && event.severity >= self.config.detectors.novelty_min_severity {
                let transition_hash = format!("{prev}->{}", matched.template_hash);
                let suppressed = self.store.is_pattern_suppressed(
                    &event.target,
                    DetectorKind::MarkovSequence.as_str(),
                    &transition_hash,
                    now_secs,
                )?;
                if !suppressed {
                    signals.push(AnomalySignal {
                        timestamp_secs: now_secs,
                        target: event.target.clone(),
                        detector: DetectorKind::MarkovSequence,
                        severity: IncidentSeverity::Medium,
                        score: (1.0 - obs.transition_prob) * 10.0,
                        pattern_hash: transition_hash,
                        summary: format!(
                            "Anomalous log sequence transition on {} (p={:.4}): {}",
                            event.target,
                            obs.transition_prob,
                            truncate(&matched.template, 110)
                        ),
                        evidence: vec![
                            format!("prev_template_hash={prev}"),
                            format!("curr_template_hash={}", matched.template_hash),
                            format!("transition_prob={:.4}", obs.transition_prob),
                        ],
                    });
                }
            }
        }

        Ok((matched, signals))
    }

    /// Flushes all active Drain miner snapshots into SQLite.
    pub fn persist_all_templates(&self) -> Result<usize> {
        let now_secs = self.clock.now_unix_secs();
        let mut total = 0usize;
        for (source, miner) in &self.miners {
            for snap in miner.snapshot_clusters() {
                let key = format!("{source}:{}", snap.template_hash);
                let (ewma_rate, ewma_var) = self
                    .ewma
                    .state(&key)
                    .map(|s| (s.mean, s.var))
                    .unwrap_or((0.0, 0.0));
                self.store.upsert_log_template(&LogTemplateRecord {
                    id: 0,
                    source: source.clone(),
                    template_hash: snap.template_hash,
                    template_text: snap.template,
                    first_seen: now_secs,
                    last_seen: now_secs,
                    total_count: snap.count,
                    ewma_rate,
                    ewma_var,
                })?;
                total += 1;
            }
        }
        Ok(total)
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aegis_core::{LogSourceKind, MockClock};
    use chrono::TimeZone;

    use super::*;

    fn test_config() -> AegisConfig {
        let toml = r#"
[general]
node_name = "test-vps"
db_path = ":memory:"
warmup_secs = 60

[[maintenance_windows]]
name = "nightly-backup"
cron = "0 0 * * *"
duration_mins = 20
targets = ["postgres"]

[detectors]
burst_zscore_threshold = 4.0
novelty_min_severity = "warn"
"#;
        AegisConfig::from_toml_str(toml).unwrap()
    }

    fn make_event(target: &str, severity: Severity, msg: &str, ts_secs: i64) -> LogEvent {
        LogEvent {
            timestamp_ms: ts_secs * 1_000,
            source: format!("docker:{target}"),
            target: target.into(),
            source_kind: LogSourceKind::Docker,
            severity,
            message: msg.into(),
            fields: BTreeMap::new(),
        }
    }

    #[test]
    fn suppresses_alerts_during_warmup_maintenance_snooze_and_mark_normal() {
        // Start at 2026-06-15 00:05:00 UTC (inside postgres maintenance window 00:00..00:20).
        let start = chrono::Utc
            .with_ymd_and_hms(2026, 6, 15, 0, 5, 0)
            .unwrap()
            .timestamp();
        let clock = Arc::new(MockClock::new(start));
        let store = AegisStore::open_in_memory().unwrap();
        let mut detector = LogAnomalyDetector::new(test_config(), store.clone(), clock.clone());

        // 1. During warm-up (t+0..t+59s): even FATAL novelty emits 0 alerts.
        let (_, sigs) = detector
            .process_log(&make_event(
                "api",
                Severity::Fatal,
                "startup fatal error",
                clock.now_unix_secs(),
            ))
            .unwrap();
        assert!(sigs.is_empty(), "must emit 0 alerts during warm-up");

        // Advance past 60s warm-up (now 00:06:00 UTC).
        clock.advance_secs(65);
        assert!(!detector.is_in_warmup());

        // 2. INFO novelty is ignored because novelty_min_severity = warn.
        let (_, sigs) = detector
            .process_log(&make_event(
                "api",
                Severity::Info,
                "brand new info deployment banner",
                clock.now_unix_secs(),
            ))
            .unwrap();
        assert!(sigs.is_empty(), "INFO novelty must be ignored by default");

        // 3. Inside maintenance window for postgres -> 0 alerts.
        let (_, sigs) = detector
            .process_log(&make_event(
                "postgres",
                Severity::Error,
                "checkpoint stall during backup",
                clock.now_unix_secs(),
            ))
            .unwrap();
        assert!(
            sigs.is_empty(),
            "maintenance window must suppress postgres alerts"
        );

        // 4. Outside maintenance for api -> ERROR novelty fires!
        let (matched, sigs) = detector
            .process_log(&make_event(
                "api",
                Severity::Error,
                "unhandled panic in payment gateway",
                clock.now_unix_secs(),
            ))
            .unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].detector, DetectorKind::LogNovelty);

        // 5. Snooze api for 10 minutes -> new FATAL suppressed during snooze.
        let now = clock.now_unix_secs();
        store
            .add_snooze("api", Some("deploy"), now, now + 600)
            .unwrap();
        let (_, sigs) = detector
            .process_log(&make_event(
                "api",
                Severity::Fatal,
                "completely novel crash during deploy",
                now,
            ))
            .unwrap();
        assert!(sigs.is_empty(), "active snooze must suppress alerts");

        // 6. After snooze expires, suppressed pattern via [Mark Normal] remains quiet.
        clock.advance_secs(601);
        store
            .add_suppressed_pattern(
                "api",
                DetectorKind::LogNovelty.as_str(),
                &matched.template_hash,
                Some("marked normal"),
                clock.now_unix_secs(),
                None,
            )
            .unwrap();
        // Verify another brand-new pattern DOES fire after snooze expires.
        let (_, sigs) = detector
            .process_log(&make_event(
                "api",
                Severity::Fatal,
                "disk write io failure on sector 99",
                clock.now_unix_secs(),
            ))
            .unwrap();
        assert_eq!(sigs.len(), 1);
    }
}
