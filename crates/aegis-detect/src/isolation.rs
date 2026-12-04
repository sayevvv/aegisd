use std::collections::VecDeque;

/// Deterministic SplitMix64 PRNG (zero external deps, zero `unsafe`).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64))
    }
}

#[derive(Debug, Clone)]
enum IsoNode {
    External {
        size: usize,
    },
    Internal {
        feature: usize,
        min_v: f64,
        max_v: f64,
        split: f64,
        left: Box<IsoNode>,
        right: Box<IsoNode>,
    },
}

impl IsoNode {
    fn build(
        data: &[Vec<f64>],
        indices: &[usize],
        depth: usize,
        max_depth: usize,
        rng: &mut SplitMix64,
    ) -> Self {
        if depth >= max_depth || indices.len() <= 1 {
            return Self::External {
                size: indices.len(),
            };
        }

        let dims = data[indices[0]].len();
        if dims == 0 {
            return Self::External {
                size: indices.len(),
            };
        }

        for _ in 0..dims {
            let feature = rng.next_usize(dims);
            let mut min_v = f64::INFINITY;
            let mut max_v = f64::NEG_INFINITY;
            for &idx in indices {
                let v = data[idx][feature];
                if v < min_v {
                    min_v = v;
                }
                if v > max_v {
                    max_v = v;
                }
            }
            if (max_v - min_v) > 1e-12 {
                let split = min_v + rng.next_f64() * (max_v - min_v);
                let mut left_idx = Vec::with_capacity(indices.len() / 2);
                let mut right_idx = Vec::with_capacity(indices.len() / 2);
                for &idx in indices {
                    if data[idx][feature] < split {
                        left_idx.push(idx);
                    } else {
                        right_idx.push(idx);
                    }
                }
                if left_idx.is_empty() || right_idx.is_empty() {
                    continue;
                }
                return Self::Internal {
                    feature,
                    min_v,
                    max_v,
                    split,
                    left: Box::new(Self::build(data, &left_idx, depth + 1, max_depth, rng)),
                    right: Box::new(Self::build(data, &right_idx, depth + 1, max_depth, rng)),
                };
            }
        }

        Self::External {
            size: indices.len(),
        }
    }

    fn path_length(&self, point: &[f64], depth: usize) -> f64 {
        match self {
            Self::External { size } => depth as f64 + average_path_length(*size),
            Self::Internal {
                feature,
                min_v,
                max_v,
                split,
                left,
                right,
            } => {
                let val = point.get(*feature).copied().unwrap_or(0.0);
                // Range-aware isolation: points far outside a node's training support
                // are isolated immediately without being masked by bimodal clusters (e.g. cron).
                let margin = (max_v - min_v) * 0.25;
                if val < *min_v - margin || val > *max_v + margin {
                    return depth as f64;
                }
                if val < *split {
                    left.path_length(point, depth + 1)
                } else {
                    right.path_length(point, depth + 1)
                }
            }
        }
    }
}

/// Average path length of an unsuccessful BST search `c(n)` (Liu et al., 2008).
fn average_path_length(n: usize) -> f64 {
    if n <= 1 {
        return 0.0;
    }
    if n == 2 {
        return 1.0;
    }
    let nf = n as f64;
    let harmonic = (nf - 1.0).ln() + 0.577_215_664_9;
    2.0 * harmonic - (2.0 * (nf - 1.0) / nf)
}

/// Pure-Rust Multivariate Isolation Forest (Liu et al., 2008) for detecting
/// multi-metric anomalies (e.g. low CPU + stalled latency or correlated spikes).
/// Opt-in via `detectors.enable_isolation_forest`.
#[derive(Debug, Clone)]
pub struct IsolationForest {
    num_trees: usize,
    subsample_size: usize,
    trained_subsample_size: usize,
    score_threshold: f64,
    trees: Vec<IsoNode>,
    seed: u64,
}

impl IsolationForest {
    pub fn new(num_trees: usize, subsample_size: usize, score_threshold: f64) -> Self {
        Self {
            num_trees: num_trees.max(8),
            subsample_size: subsample_size.max(16),
            trained_subsample_size: 0,
            score_threshold: score_threshold.clamp(0.5, 0.99),
            trees: Vec::new(),
            seed: 0xae91_5001u64.wrapping_add(0x42),
        }
    }

    pub fn fit(&mut self, samples: &[Vec<f64>]) {
        if samples.len() < 8 {
            return;
        }
        let sub_n = samples.len().min(self.subsample_size);
        self.trained_subsample_size = sub_n;
        let max_depth = ((sub_n as f64).log2().ceil() as usize).max(1);
        let mut rng = SplitMix64::new(self.seed);

        let mut all_indices: Vec<usize> = (0..samples.len()).collect();
        self.trees.clear();
        self.trees.reserve(self.num_trees);

        for _ in 0..self.num_trees {
            for i in 0..sub_n {
                let j = i + rng.next_usize(all_indices.len() - i);
                all_indices.swap(i, j);
            }
            let tree = IsoNode::build(samples, &all_indices[..sub_n], 0, max_depth, &mut rng);
            self.trees.push(tree);
        }
    }

    pub fn is_trained(&self) -> bool {
        !self.trees.is_empty()
    }

    /// Computes anomaly score `s(x, n) in [0, 1]`. Values closer to 1.0 indicate anomalies.
    pub fn score(&self, point: &[f64]) -> f64 {
        if self.trees.is_empty() {
            return 0.0;
        }
        let avg_path: f64 = self
            .trees
            .iter()
            .map(|t| t.path_length(point, 0))
            .sum::<f64>()
            / (self.trees.len() as f64);
        let cn = average_path_length(self.trained_subsample_size.max(2));
        if cn <= 0.0 {
            return 0.0;
        }
        2.0_f64.powf(-avg_path / cn)
    }

    pub fn is_anomaly(&self, point: &[f64]) -> bool {
        self.is_trained() && self.score(point) >= self.score_threshold
    }
}

/// Sliding-window online wrapper that accumulates baseline metric vectors, periodically
/// refits the Isolation Forest, and flags multivariate outliers.
#[derive(Debug)]
pub struct OnlineIsolationDetector {
    forest: IsolationForest,
    window: VecDeque<Vec<f64>>,
    max_window: usize,
    min_train_samples: usize,
    refit_every: usize,
    seen_since_refit: usize,
}

impl Default for OnlineIsolationDetector {
    fn default() -> Self {
        Self::new(64, 128, 0.75)
    }
}

impl OnlineIsolationDetector {
    pub fn new(num_trees: usize, subsample_size: usize, score_threshold: f64) -> Self {
        Self {
            forest: IsolationForest::new(num_trees, subsample_size, score_threshold),
            window: VecDeque::with_capacity(256),
            max_window: 256,
            min_train_samples: 48,
            refit_every: 32,
            seen_since_refit: 0,
        }
    }

    pub fn observe(&mut self, point: Vec<f64>) -> (bool, f64) {
        let score = if self.forest.is_trained() {
            self.forest.score(&point)
        } else {
            0.0
        };
        let anomalous = self.forest.is_anomaly(&point);

        if !anomalous {
            if self.window.len() >= self.max_window {
                self.window.pop_front();
            }
            self.window.push_back(point);
            self.seen_since_refit += 1;

            if self.window.len() >= self.min_train_samples
                && (!self.forest.is_trained() || self.seen_since_refit >= self.refit_every)
            {
                let slice: Vec<Vec<f64>> = self.window.iter().cloned().collect();
                self.forest.fit(&slice);
                self.seen_since_refit = 0;
            }
        }

        (anomalous, score)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_forest_evaluates_precision_recall_and_daily_cron_fpr() {
        let mut rng = SplitMix64::new(12345);
        // Feature vector: [cpu_pct, mem_pct, load_1m, http_latency_ms]
        let mut train = Vec::new();
        // 180 normal traffic points + 20 daily-cron backup points (elevated CPU/load, normal latency)
        for _ in 0..180 {
            train.push(vec![
                15.0 + rng.next_f64() * 12.0,
                42.0 + rng.next_f64() * 8.0,
                0.5 + rng.next_f64() * 0.6,
                18.0 + rng.next_f64() * 14.0,
            ]);
        }
        for _ in 0..20 {
            train.push(vec![
                48.0 + rng.next_f64() * 10.0,
                55.0 + rng.next_f64() * 5.0,
                2.0 + rng.next_f64() * 0.5,
                30.0 + rng.next_f64() * 15.0,
            ]);
        }

        let mut forest = IsolationForest::new(100, 128, 0.75);
        forest.fit(&train);

        // Evaluate FPR on 100 unseen normal + daily-cron samples.
        let mut false_positives = 0usize;
        let eval_normal = 100usize;
        let mut max_normal_score = 0.0_f64;
        for i in 0..eval_normal {
            let pt = if i % 10 == 0 {
                // Daily cron pattern
                vec![
                    50.0 + rng.next_f64() * 8.0,
                    56.0 + rng.next_f64() * 4.0,
                    2.1 + rng.next_f64() * 0.4,
                    32.0 + rng.next_f64() * 10.0,
                ]
            } else {
                vec![
                    16.0 + rng.next_f64() * 10.0,
                    43.0 + rng.next_f64() * 6.0,
                    0.6 + rng.next_f64() * 0.5,
                    20.0 + rng.next_f64() * 10.0,
                ]
            };
            max_normal_score = max_normal_score.max(forest.score(&pt));
            if forest.is_anomaly(&pt) {
                false_positives += 1;
            }
        }

        // Evaluate Recall on 20 injected anomalies (10 deadlocks: 0% CPU + 8000ms latency; 10 severe OOM/CPU storms).
        let mut true_positives = 0usize;
        let total_anomalies = 20usize;
        let mut min_anom_score = 1.0_f64;
        for i in 0..total_anomalies {
            let pt = if i < 10 {
                vec![0.2, 60.0, 0.1, 8000.0 + rng.next_f64() * 500.0]
            } else {
                vec![98.0, 96.0, 14.0, 4500.0]
            };
            min_anom_score = min_anom_score.min(forest.score(&pt));
            if forest.is_anomaly(&pt) {
                true_positives += 1;
            }
        }

        let fpr = false_positives as f64 / eval_normal as f64;
        let recall = true_positives as f64 / total_anomalies as f64;
        let precision = true_positives as f64 / (true_positives + false_positives).max(1) as f64;
        println!(
            "IsolationForest eval: precision={precision:.3}, recall={recall:.3}, cron+normal FPR={fpr:.3}, max_normal_score={max_normal_score:.3}, min_anom_score={min_anom_score:.3}"
        );

        assert!(
            fpr <= 0.05,
            "IsolationForest cron+normal FPR too high: {fpr:.3}"
        );
        assert!(
            recall >= 0.90,
            "IsolationForest recall too low: {recall:.3}"
        );
        assert!(
            precision >= 0.80,
            "IsolationForest precision too low: {precision:.3}"
        );
    }
}
