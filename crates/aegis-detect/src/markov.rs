use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MarkovObservation {
    pub is_anomalous: bool,
    pub transition_prob: f64,
    pub prev_observations: u64,
}

#[derive(Debug, Default)]
struct TargetMarkovState {
    last_template: Option<String>,
    total_transitions: u64,
    outgoing_totals: HashMap<String, u64>,
    pair_counts: HashMap<(String, String), u64>,
}

/// First-order Markov chain detector for anomalous log template transitions
/// `P(template_t | template_{t-1})`. Opt-in via `detectors.enable_markov_sequence`.
pub struct MarkovSequenceDetector {
    prob_threshold: f64,
    min_total_transitions: u64,
    min_prev_observations: u64,
    max_pairs_per_target: usize,
    targets: HashMap<String, TargetMarkovState>,
}

impl Default for MarkovSequenceDetector {
    fn default() -> Self {
        Self::new(0.01, 50, 10)
    }
}

impl MarkovSequenceDetector {
    pub fn new(
        prob_threshold: f64,
        min_total_transitions: u64,
        min_prev_observations: u64,
    ) -> Self {
        Self {
            prob_threshold: prob_threshold.clamp(0.0001, 0.5),
            min_total_transitions,
            min_prev_observations,
            max_pairs_per_target: 4_000,
            targets: HashMap::new(),
        }
    }

    /// Observes a template hash for `target` and evaluates transition probability
    /// against the learned Markov chain. When `training_mode` is true (e.g. during
    /// warm-up), novel transitions are absorbed into the baseline without alerting.
    pub fn observe(
        &mut self,
        target: &str,
        template_hash: &str,
        training_mode: bool,
    ) -> MarkovObservation {
        let state = self.targets.entry(target.to_string()).or_default();

        let obs = if let Some(prev) = state.last_template.clone() {
            let prev_total = state.outgoing_totals.get(&prev).copied().unwrap_or(0);
            let pair_key = (prev.clone(), template_hash.to_string());
            let pair_count = state.pair_counts.get(&pair_key).copied().unwrap_or(0);

            let vocab = state.outgoing_totals.len().max(1) as f64;
            let prob = if prev_total > 0 {
                (pair_count as f64) / (prev_total as f64)
            } else {
                1.0 / vocab
            };

            let is_anomalous = !training_mode
                && state.total_transitions >= self.min_total_transitions
                && prev_total >= self.min_prev_observations
                && pair_count == 0
                && prob < self.prob_threshold;

            if training_mode || !is_anomalous {
                if state.pair_counts.len() < self.max_pairs_per_target
                    || state.pair_counts.contains_key(&pair_key)
                {
                    *state.pair_counts.entry(pair_key).or_insert(0) += 1;
                }
                *state.outgoing_totals.entry(prev).or_insert(0) += 1;
                state.total_transitions += 1;
            }

            MarkovObservation {
                is_anomalous,
                transition_prob: prob,
                prev_observations: prev_total,
            }
        } else {
            MarkovObservation {
                is_anomalous: false,
                transition_prob: 1.0,
                prev_observations: 0,
            }
        };

        state.last_template = Some(template_hash.to_string());
        obs
    }

    pub fn last_template(&self, target: &str) -> Option<&str> {
        self.targets
            .get(target)
            .and_then(|s| s.last_template.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markov_evaluates_precision_recall_and_cron_false_positive_rate() {
        let mut det = MarkovSequenceDetector::new(0.01, 40, 8);

        // Baseline training: normal request lifecycle (req_start -> db_query -> req_done)
        // plus nightly cron (req_done -> cron_backup_start -> cron_backup_done -> req_start).
        for _ in 0..30 {
            for t in ["req_start", "db_query", "req_done"] {
                let _ = det.observe("api", t, true);
            }
        }
        for _ in 0..10 {
            for t in [
                "cron_backup_start",
                "cron_backup_done",
                "req_start",
                "db_query",
                "req_done",
            ] {
                let _ = det.observe("api", t, true);
            }
        }

        // Evaluation on normal + cron workload (expect 0% FPR on cron).
        let mut normal_eval_count = 0usize;
        let mut false_positives = 0usize;
        for cycle in 0..20 {
            let seq: &[&str] = if cycle % 5 == 0 {
                &[
                    "cron_backup_start",
                    "cron_backup_done",
                    "req_start",
                    "db_query",
                    "req_done",
                ]
            } else {
                &["req_start", "db_query", "req_done"]
            };
            for &tok in seq {
                let obs = det.observe("api", tok, false);
                normal_eval_count += 1;
                if obs.is_anomalous {
                    false_positives += 1;
                }
            }
        }

        // Inject 10 anomalous sequence jumps (e.g. req_start -> unexpected_crash_dump).
        let mut true_positives = 0usize;
        let total_anomalies = 10usize;
        for _ in 0..total_anomalies {
            let _ = det.observe("api", "req_start", false);
            let obs = det.observe("api", "unexpected_crash_dump", false);
            if obs.is_anomalous {
                true_positives += 1;
            }
        }

        let fpr = false_positives as f64 / normal_eval_count as f64;
        let recall = true_positives as f64 / total_anomalies as f64;
        let precision = true_positives as f64 / (true_positives + false_positives).max(1) as f64;
        println!(
            "Markov eval: precision={precision:.3}, recall={recall:.3}, cron+normal FPR={fpr:.4}"
        );

        assert!(fpr <= 0.02, "cron/normal FPR too high: {fpr:.4}");
        assert!(
            recall >= 0.90,
            "sequence anomaly recall too low: {recall:.4}"
        );
        assert!(
            precision >= 0.90,
            "sequence anomaly precision too low: {precision:.4}"
        );
    }
}
