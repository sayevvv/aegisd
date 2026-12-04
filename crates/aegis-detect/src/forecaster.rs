use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use aegis_core::{
    AegisConfig, AnomalySignal, Clock, DetectorKind, IncidentSeverity, MetricSample, Result,
};
use aegis_drain::template_hash_hex;
use aegis_store::AegisStore;

use crate::isolation::OnlineIsolationDetector;

const MAX_WINDOW_SAMPLES: usize = 60;
const MIN_FORECAST_SAMPLES: usize = 6;
const MIN_FORECAST_SPAN_SECS: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ForecastResult {
    /// Robust Theil-Sen median slope in units per second.
    pub slope_per_sec: f64,
    /// Coefficient of determination (0..=1) indicating linear trend consistency.
    pub r_squared: f64,
    /// Current latest metric value.
    pub current_value: f64,
    /// Capacity limit (e.g. memory limit bytes or 100.0%).
    pub capacity_limit: f64,
    /// Estimated hours until `capacity_limit` is reached.
    pub eta_hours: f64,
}

/// Sliding-window Theil-Sen median slope + OLS R^2 trend forecaster.
#[derive(Debug, Default)]
pub struct ResourceForecaster {
    windows: HashMap<(String, String), VecDeque<(i64, f64)>>,
    limits: HashMap<(String, String), f64>,
}

impl ResourceForecaster {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_limit(&mut self, target: &str, metric_name: &str, limit: f64) {
        if limit > 0.0 && limit.is_finite() {
            self.limits
                .insert((target.to_string(), metric_name.to_string()), limit);
        }
    }

    pub fn observe(&mut self, sample: &MetricSample) -> Option<ForecastResult> {
        let key = (sample.target.clone(), sample.metric_name.clone());
        let win = self
            .windows
            .entry(key.clone())
            .or_insert_with(|| VecDeque::with_capacity(MAX_WINDOW_SAMPLES));

        // Detect container restart / memory drop: if value drops sharply by >40% below previous,
        // reset the sliding window so post-restart recovery doesn't carry stale leak slope.
        if let Some(&(_, prev_val)) = win.back()
            && prev_val > 0.0
            && sample.value < prev_val * 0.6
        {
            win.clear();
        }

        win.push_back((sample.timestamp_secs, sample.value));
        while win.len() > MAX_WINDOW_SAMPLES {
            win.pop_front();
        }

        let limit = self.limits.get(&key).copied()?;
        Self::forecast_slice(win, limit)
    }

    pub fn forecast_points(points: &[(i64, f64)], capacity_limit: f64) -> Option<ForecastResult> {
        if points.len() < MIN_FORECAST_SAMPLES || capacity_limit <= 0.0 {
            return None;
        }
        let t0 = points.first()?.0;
        let tn = points.last()?.0;
        if tn - t0 < MIN_FORECAST_SPAN_SECS {
            return None;
        }

        // Compute all pairwise slopes for Theil-Sen median estimator.
        let n = points.len();
        let mut slopes = Vec::with_capacity((n * (n - 1)) / 2);
        for i in 0..n {
            for j in (i + 1)..n {
                let dt = (points[j].0 - points[i].0) as f64;
                if dt > 0.0 {
                    slopes.push((points[j].1 - points[i].1) / dt);
                }
            }
        }
        if slopes.is_empty() {
            return None;
        }
        slopes.sort_by(|a, b| a.total_cmp(b));
        let mid = slopes.len() / 2;
        let slope_per_sec = if slopes.len() % 2 == 0 {
            (slopes[mid - 1] + slopes[mid]) * 0.5
        } else {
            slopes[mid]
        };

        if slope_per_sec <= 0.0 || !slope_per_sec.is_finite() {
            return None;
        }

        let r_squared = compute_ols_r_squared(points);
        let current_value = points.last()?.1;
        let remaining = (capacity_limit - current_value).max(0.0);
        let eta_secs = remaining / slope_per_sec;
        let eta_hours = eta_secs / 3_600.0;

        Some(ForecastResult {
            slope_per_sec,
            r_squared,
            current_value,
            capacity_limit,
            eta_hours,
        })
    }

    fn forecast_slice(win: &VecDeque<(i64, f64)>, capacity_limit: f64) -> Option<ForecastResult> {
        let pts: Vec<(i64, f64)> = win.iter().copied().collect();
        Self::forecast_points(&pts, capacity_limit)
    }
}

fn compute_ols_r_squared(points: &[(i64, f64)]) -> f64 {
    let n = points.len() as f64;
    if n < 2.0 {
        return 0.0;
    }
    let t0 = points[0].0 as f64;
    let xs: Vec<f64> = points.iter().map(|(t, _)| *t as f64 - t0).collect();
    let ys: Vec<f64> = points.iter().map(|(_, y)| *y).collect();

    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = ys.iter().sum::<f64>() / n;

    let mut sxx = 0.0;
    let mut syy = 0.0;
    let mut sxy = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = x - mean_x;
        let dy = y - mean_y;
        sxx += dx * dx;
        syy += dy * dy;
        sxy += dx * dy;
    }
    if sxx <= 0.0 || syy <= 0.0 {
        return 0.0;
    }
    let r = sxy / (sxx.sqrt() * syy.sqrt());
    (r * r).clamp(0.0, 1.0)
}

/// Evaluates incoming `MetricSample` telemetry for predictive OOM/Disk exhaustion,
/// consecutive HTTP health probe failures, non-zero container exits, and optional
/// multivariate Isolation Forest anomalies.
pub struct MetricAnomalyDetector {
    config: AegisConfig,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    forecaster: ResourceForecaster,
    http_fail_streaks: HashMap<String, u32>,
    isolation_detectors: HashMap<String, OnlineIsolationDetector>,
    latest_feature_snapshot: HashMap<String, [f64; 3]>,
}

impl MetricAnomalyDetector {
    pub fn new(config: AegisConfig, store: AegisStore, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            store,
            clock,
            forecaster: ResourceForecaster::new(),
            http_fail_streaks: HashMap::new(),
            isolation_detectors: HashMap::new(),
            latest_feature_snapshot: HashMap::new(),
        }
    }

    pub fn process_metric(&mut self, sample: &MetricSample) -> Result<Option<AnomalySignal>> {
        let now_secs = self.clock.now_unix_secs();

        // Update capacity limits dynamically from companion telemetry metrics.
        match sample.metric_name.as_str() {
            "container_memory_limit_bytes" => {
                self.forecaster
                    .set_limit(&sample.target, "container_memory_bytes", sample.value);
                return Ok(None);
            }
            "host_memory_total_bytes" => {
                self.forecaster
                    .set_limit(&sample.target, "host_memory_used_bytes", sample.value);
                return Ok(None);
            }
            "disk_total_bytes" => {
                self.forecaster
                    .set_limit(&sample.target, "disk_used_bytes", sample.value);
                return Ok(None);
            }
            "disk_used_percent" => {
                self.forecaster
                    .set_limit(&sample.target, "disk_used_percent", 100.0);
            }
            "host_memory_percent" | "container_memory_percent" => {
                self.forecaster
                    .set_limit(&sample.target, &sample.metric_name, 100.0);
            }
            _ => {}
        }

        // Skip alerting during maintenance windows or active snoozes.
        if self
            .config
            .is_in_maintenance(self.clock.now_utc(), &sample.target)
            .is_some()
            || self.store.is_snoozed(&sample.target, now_secs)?
        {
            return Ok(None);
        }

        // 1. HTTP probe failure tracking (require 2 consecutive failures to avoid 1-blip noise).
        if let Some(check_name) = sample.metric_name.strip_prefix("http_probe_ok:") {
            let streak = self
                .http_fail_streaks
                .entry(format!("{}:{check_name}", sample.target))
                .or_insert(0);
            if sample.value < 0.5 {
                *streak += 1;
                if *streak >= 2 {
                    let pattern_hash = template_hash_hex(&format!("http_probe:{check_name}"));
                    if self.store.is_pattern_suppressed(
                        &sample.target,
                        DetectorKind::HttpProbeFailed.as_str(),
                        &pattern_hash,
                        now_secs,
                    )? {
                        return Ok(None);
                    }
                    return Ok(Some(AnomalySignal {
                        timestamp_secs: now_secs,
                        target: sample.target.clone(),
                        detector: DetectorKind::HttpProbeFailed,
                        severity: IncidentSeverity::High,
                        score: f64::from(*streak) * 3.0,
                        pattern_hash,
                        summary: format!(
                            "HTTP health probe '{check_name}' failed {} consecutive times on {}",
                            *streak, sample.target
                        ),
                        evidence: vec![
                            format!("check={check_name}"),
                            format!("consecutive_failures={}", *streak),
                        ],
                    }));
                }
            } else {
                *streak = 0;
            }
            return Ok(None);
        }

        // 2. Non-zero Docker container exit event (crashloop signal).
        if sample.metric_name == "container_exit_code" && sample.value != 0.0 {
            let pattern_hash = template_hash_hex(&format!(
                "container_exit:{}:{}",
                sample.target, sample.value as i64
            ));
            if self.store.is_pattern_suppressed(
                &sample.target,
                DetectorKind::ContainerExit.as_str(),
                &pattern_hash,
                now_secs,
            )? {
                return Ok(None);
            }
            return Ok(Some(AnomalySignal {
                timestamp_secs: now_secs,
                target: sample.target.clone(),
                detector: DetectorKind::ContainerExit,
                severity: IncidentSeverity::Critical,
                score: 10.0,
                pattern_hash,
                summary: format!(
                    "Container '{}' exited abnormally with code {}",
                    sample.target, sample.value as i64
                ),
                evidence: vec![format!("exit_code={}", sample.value as i64)],
            }));
        }

        // 3. Predictive OOM / Memory Leak ETA.
        if sample.metric_name == "container_memory_bytes"
            || sample.metric_name == "host_memory_used_bytes"
        {
            if let Some(forecast) = self.forecaster.observe(sample)
                && forecast.r_squared >= 0.70
                && forecast.eta_hours <= self.config.detectors.oom_eta_warn_hours
            {
                let pattern_hash =
                    template_hash_hex(&format!("oom_eta:{}:{}", sample.target, sample.metric_name));
                if self.store.is_pattern_suppressed(
                    &sample.target,
                    DetectorKind::MemoryLeakEta.as_str(),
                    &pattern_hash,
                    now_secs,
                )? {
                    return Ok(None);
                }
                let mb_per_sec = forecast.slope_per_sec / (1024.0 * 1024.0);
                let used_mb = forecast.current_value / (1024.0 * 1024.0);
                let limit_mb = forecast.capacity_limit / (1024.0 * 1024.0);
                let severity = if forecast.eta_hours <= 0.5 {
                    IncidentSeverity::Critical
                } else {
                    IncidentSeverity::High
                };
                return Ok(Some(AnomalySignal {
                    timestamp_secs: now_secs,
                    target: sample.target.clone(),
                    detector: DetectorKind::MemoryLeakEta,
                    severity,
                    score: (self.config.detectors.oom_eta_warn_hours
                        / forecast.eta_hours.max(0.05))
                    .min(20.0),
                    pattern_hash,
                    summary: format!(
                        "Predictive OOM on {}: {:.1}/{:.1} MB (+{:.2} MB/s, ETA {:.2}h, R²={:.2})",
                        sample.target,
                        used_mb,
                        limit_mb,
                        mb_per_sec,
                        forecast.eta_hours,
                        forecast.r_squared
                    ),
                    evidence: vec![
                        format!("used_mb={used_mb:.1}"),
                        format!("limit_mb={limit_mb:.1}"),
                        format!("slope_mb_per_sec={mb_per_sec:.3}"),
                        format!("eta_hours={:.3}", forecast.eta_hours),
                        format!("r_squared={:.3}", forecast.r_squared),
                    ],
                }));
            }
            return Ok(None);
        }

        // 4. Predictive Disk Full ETA.
        if (sample.metric_name == "disk_used_bytes" || sample.metric_name == "disk_used_percent")
            && let Some(forecast) = self.forecaster.observe(sample)
            && forecast.r_squared >= 0.70
            && forecast.eta_hours <= self.config.detectors.disk_eta_warn_hours
        {
            let pattern_hash = template_hash_hex(&format!(
                "disk_eta:{}:{}",
                sample.target, sample.metric_name
            ));
            if self.store.is_pattern_suppressed(
                &sample.target,
                DetectorKind::DiskFullEta.as_str(),
                &pattern_hash,
                now_secs,
            )? {
                return Ok(None);
            }
            return Ok(Some(AnomalySignal {
                timestamp_secs: now_secs,
                target: sample.target.clone(),
                detector: DetectorKind::DiskFullEta,
                severity: if forecast.eta_hours <= 2.0 {
                    IncidentSeverity::Critical
                } else {
                    IncidentSeverity::High
                },
                score: (self.config.detectors.disk_eta_warn_hours / forecast.eta_hours.max(0.1))
                    .min(20.0),
                pattern_hash,
                summary: format!(
                    "Predictive disk exhaustion on {}: ETA {:.2}h (R²={:.2})",
                    sample.target, forecast.eta_hours, forecast.r_squared
                ),
                evidence: vec![
                    format!("current={:.2}", forecast.current_value),
                    format!("limit={:.2}", forecast.capacity_limit),
                    format!("eta_hours={:.3}", forecast.eta_hours),
                    format!("r_squared={:.3}", forecast.r_squared),
                ],
            }));
        }

        // 5. Optional Multivariate Isolation Forest over [cpu%, mem%, load/latency].
        if self.config.detectors.enable_isolation_forest {
            let feat = self
                .latest_feature_snapshot
                .entry(sample.target.clone())
                .or_insert([0.0, 0.0, 0.0]);
            let mut updated_vec = false;
            match sample.metric_name.as_str() {
                "host_cpu_percent" | "container_cpu_percent" => {
                    feat[0] = sample.value;
                    updated_vec = true;
                }
                "host_memory_percent" | "container_memory_percent" => {
                    feat[1] = sample.value;
                    updated_vec = true;
                }
                "host_load_1m" => {
                    feat[2] = sample.value;
                    updated_vec = true;
                }
                name if name.starts_with("http_probe_latency_ms:") => {
                    feat[2] = sample.value;
                    updated_vec = true;
                }
                _ => {}
            }
            if updated_vec {
                let point = feat.to_vec();
                let iso = self
                    .isolation_detectors
                    .entry(sample.target.clone())
                    .or_default();
                let (anomalous, score) = iso.observe(point);
                if anomalous {
                    let pattern_hash = template_hash_hex(&format!("iforest:{}", sample.target));
                    if !self.store.is_pattern_suppressed(
                        &sample.target,
                        DetectorKind::IsolationForest.as_str(),
                        &pattern_hash,
                        now_secs,
                    )? {
                        return Ok(Some(AnomalySignal {
                            timestamp_secs: now_secs,
                            target: sample.target.clone(),
                            detector: DetectorKind::IsolationForest,
                            severity: IncidentSeverity::Medium,
                            score: score * 10.0,
                            pattern_hash,
                            summary: format!(
                                "Multivariate metric anomaly on {} (IsolationForest score={score:.3})",
                                sample.target
                            ),
                            evidence: vec![format!("iforest_score={score:.4}")],
                        }));
                    }
                }
            }
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::MockClock;

    use super::*;

    #[test]
    fn predicts_oom_eta_accurately_on_memory_leak_trend_and_resets_after_restart() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let cfg = AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps"
db_path = ":memory:"

[detectors]
oom_eta_warn_hours = 4.0
"#,
        )
        .unwrap();

        let mut det = MetricAnomalyDetector::new(cfg, store, clock.clone());
        let limit_bytes = 256.0 * 1024.0 * 1024.0; // 256 MB limit

        det.process_metric(&MetricSample {
            timestamp_secs: clock.now_unix_secs(),
            target: "memleak".into(),
            metric_name: "container_memory_limit_bytes".into(),
            value: limit_bytes,
        })
        .unwrap();

        // Simulate +2 MB/sec memory leak sampled every 5 seconds.
        let mut fired = None;
        for step in 0..8 {
            let ts = clock.now_unix_secs();
            let used = (40.0 + (step as f64) * 10.0) * 1024.0 * 1024.0;
            if let Some(sig) = det
                .process_metric(&MetricSample {
                    timestamp_secs: ts,
                    target: "memleak".into(),
                    metric_name: "container_memory_bytes".into(),
                    value: used,
                })
                .unwrap()
            {
                fired = Some(sig);
            }
            clock.advance_secs(5);
        }

        let sig = fired.expect("2 MB/s leak toward 256 MB must trigger MemoryLeakEta");
        assert_eq!(sig.detector, DetectorKind::MemoryLeakEta);
        assert!(sig.summary.contains("Predictive OOM on memleak"));

        // Simulate post-restart memory drop back to 15 MB -> must NOT alert immediately.
        let after_restart = det
            .process_metric(&MetricSample {
                timestamp_secs: clock.now_unix_secs(),
                target: "memleak".into(),
                metric_name: "container_memory_bytes".into(),
                value: 15.0 * 1024.0 * 1024.0,
            })
            .unwrap();
        assert!(after_restart.is_none());
    }

    #[test]
    fn http_probe_requires_two_consecutive_failures() {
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
        let mut det = MetricAnomalyDetector::new(cfg, store, clock.clone());

        let first = det
            .process_metric(&MetricSample {
                timestamp_secs: clock.now_unix_secs(),
                target: "postgres".into(),
                metric_name: "http_probe_ok:api-health".into(),
                value: 0.0,
            })
            .unwrap();
        assert!(first.is_none(), "single probe blip must not fire");

        clock.advance_secs(10);
        let second = det
            .process_metric(&MetricSample {
                timestamp_secs: clock.now_unix_secs(),
                target: "postgres".into(),
                metric_name: "http_probe_ok:api-health".into(),
                value: 0.0,
            })
            .unwrap();
        assert_eq!(second.unwrap().detector, DetectorKind::HttpProbeFailed);
    }
}
