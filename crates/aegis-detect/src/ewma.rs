use std::collections::HashMap;

/// Streaming EWMA + variance + CUSUM state for a single log template rate series.
#[derive(Debug, Clone)]
pub struct EwmaState {
    bucket_start_secs: i64,
    current_bucket_count: u64,
    buckets_seen: u64,
    pub mean: f64,
    pub var: f64,
    pub cusum_pos: f64,
    pub last_alert_bucket: Option<i64>,
}

impl EwmaState {
    pub fn new(initial_bucket: i64) -> Self {
        Self {
            bucket_start_secs: initial_bucket,
            current_bucket_count: 0,
            buckets_seen: 0,
            mean: 0.0,
            var: 0.0,
            cusum_pos: 0.0,
            last_alert_bucket: None,
        }
    }

    pub fn from_persisted(initial_bucket: i64, mean: f64, var: f64) -> Self {
        Self {
            bucket_start_secs: initial_bucket,
            current_bucket_count: 0,
            buckets_seen: if mean > 0.0 { 5 } else { 0 },
            mean,
            var,
            cusum_pos: 0.0,
            last_alert_bucket: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BurstObservation {
    pub is_burst: bool,
    pub bucket_count: u64,
    pub ewma_mean: f64,
    pub ewma_var: f64,
    pub z_score: f64,
    pub cusum: f64,
}

/// Time-bucketed streaming EWMA + Modified Z-Score + CUSUM burst detector.
/// Operates exclusively on caller-provided timestamps (never reads system clock directly).
pub struct EwmaBurstDetector {
    bucket_secs: i64,
    alpha: f64,
    zscore_threshold: f64,
    cusum_slack: f64,
    cusum_threshold: f64,
    min_baseline_buckets: u64,
    min_burst_count: u64,
    states: HashMap<String, EwmaState>,
}

impl EwmaBurstDetector {
    pub fn new(zscore_threshold: f64) -> Self {
        Self {
            bucket_secs: 10,
            alpha: 0.2,
            zscore_threshold: zscore_threshold.max(1.0),
            cusum_slack: 0.5,
            cusum_threshold: (zscore_threshold * 1.5).max(5.0),
            min_baseline_buckets: 5,
            min_burst_count: 5,
            states: HashMap::new(),
        }
    }

    pub fn with_bucket_secs(mut self, bucket_secs: i64) -> Self {
        self.bucket_secs = bucket_secs.max(1);
        self
    }

    pub fn seed_state(&mut self, key: String, now_secs: i64, mean: f64, var: f64) {
        let bucket = align_bucket(now_secs, self.bucket_secs);
        self.states
            .insert(key, EwmaState::from_persisted(bucket, mean, var));
    }

    pub fn state(&self, key: &str) -> Option<&EwmaState> {
        self.states.get(key)
    }

    /// Records a single occurrence of `key` at `now_secs` and evaluates whether
    /// the current rate constitutes an anomalous burst.
    pub fn record(&mut self, key: &str, now_secs: i64) -> BurstObservation {
        let bucket = align_bucket(now_secs, self.bucket_secs);
        let state = self
            .states
            .entry(key.to_string())
            .or_insert_with(|| EwmaState::new(bucket));

        // Roll over completed buckets (including silent zero-count gaps).
        if bucket > state.bucket_start_secs {
            let elapsed_buckets = ((bucket - state.bucket_start_secs) / self.bucket_secs) as u64;
            // Finalize the bucket that just finished.
            update_ewma(state, state.current_bucket_count as f64, self.alpha);
            // Account for silent buckets (capped at 60 to avoid long loops after pauses).
            let silent = elapsed_buckets.saturating_sub(1).min(60);
            for _ in 0..silent {
                update_ewma(state, 0.0, self.alpha);
            }
            state.bucket_start_secs = bucket;
            state.current_bucket_count = 0;
        }

        state.current_bucket_count += 1;
        let current = state.current_bucket_count as f64;

        // Evaluate current in-progress bucket against learned EWMA baseline.
        let std_dev = state.var.sqrt().max(1.0);
        let z_score = if state.buckets_seen >= self.min_baseline_buckets {
            (current - state.mean) / std_dev
        } else {
            0.0
        };

        let mut is_burst = false;
        if state.buckets_seen >= self.min_baseline_buckets
            && state.current_bucket_count >= self.min_burst_count
        {
            // One-sided upper CUSUM tracks sustained rate elevation.
            if z_score > self.cusum_slack {
                state.cusum_pos = (state.cusum_pos + (z_score - self.cusum_slack)).min(100.0);
            } else {
                state.cusum_pos = (state.cusum_pos - self.cusum_slack).max(0.0);
            }

            let exceeded =
                z_score >= self.zscore_threshold || state.cusum_pos >= self.cusum_threshold;
            if exceeded && state.last_alert_bucket != Some(bucket) {
                state.last_alert_bucket = Some(bucket);
                is_burst = true;
            }
        }

        BurstObservation {
            is_burst,
            bucket_count: state.current_bucket_count,
            ewma_mean: state.mean,
            ewma_var: state.var,
            z_score,
            cusum: state.cusum_pos,
        }
    }
}

#[inline]
fn align_bucket(ts_secs: i64, bucket_secs: i64) -> i64 {
    ts_secs.div_euclid(bucket_secs) * bucket_secs
}

#[inline]
fn update_ewma(state: &mut EwmaState, sample: f64, alpha: f64) {
    if state.buckets_seen == 0 {
        state.mean = sample;
        state.var = 0.0;
    } else {
        let diff = sample - state.mean;
        state.mean += alpha * diff;
        state.var = (1.0 - alpha) * (state.var + alpha * diff * diff);
    }
    state.buckets_seen += 1;
    // Decay CUSUM slightly on normal bucket rollover.
    if sample <= state.mean + 1.0 {
        state.cusum_pos = (state.cusum_pos * 0.5).max(0.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sudden_spike_after_steady_baseline() {
        let mut det = EwmaBurstDetector::new(4.0).with_bucket_secs(10);
        let base_ts = 1_700_000_000;

        // Establish 8 steady buckets with 2 events per 10s bucket.
        for b in 0..8 {
            let ts = base_ts + b * 10;
            for _ in 0..2 {
                let obs = det.record("api:tmpl1", ts);
                assert!(!obs.is_burst, "steady traffic must not alert");
            }
        }

        // Sudden spike of 25 events in bucket 8.
        let spike_ts = base_ts + 80;
        let mut triggered = false;
        for _ in 0..25 {
            let obs = det.record("api:tmpl1", spike_ts);
            if obs.is_burst {
                triggered = true;
                assert!(obs.z_score >= 4.0);
            }
        }
        assert!(triggered, "sudden rate spike must trigger EWMA burst alert");
    }
}
