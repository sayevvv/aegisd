use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::config::{HostMetricsConfig, HttpCheckConfig};
use aegis_core::{Clock, IngestEvent, MetricSample};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sysinfo::{Disks, ProcessesToUpdate, System};
use tokio::sync::watch;
use tracing::debug;

use crate::backpressure::PrioritySender;

/// Collects host CPU, RAM, load average, and configured disk mount usage metrics.
pub struct HostMetricsCollector {
    sys: System,
    disks: Disks,
    node_name: String,
    disk_mounts: Vec<String>,
    clock: Arc<dyn Clock>,
}

impl HostMetricsCollector {
    pub fn new(
        node_name: impl Into<String>,
        cfg: &HostMetricsConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let mut sys = System::new().expect("sysinfo System initialization failed");
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list().expect("sysinfo Disks initialization failed");
        Self {
            sys,
            disks,
            node_name: node_name.into(),
            disk_mounts: cfg.disk_mounts.clone(),
            clock,
        }
    }

    pub fn collect_samples(&mut self) -> Vec<MetricSample> {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.disks.refresh(true);

        let ts = self.clock.now_unix_secs();
        let total_mem = self.sys.total_memory() as f64;
        let used_mem = self.sys.used_memory() as f64;
        let mem_pct = if total_mem > 0.0 {
            (used_mem / total_mem) * 100.0
        } else {
            0.0
        };
        let load_one = System::load_average().map(|l| l.one).unwrap_or(0.0);

        let mut samples = vec![
            MetricSample {
                timestamp_secs: ts,
                target: self.node_name.clone(),
                metric_name: "host_cpu_percent".into(),
                value: f64::from(self.sys.global_cpu_usage()),
            },
            MetricSample {
                timestamp_secs: ts,
                target: self.node_name.clone(),
                metric_name: "host_memory_used_bytes".into(),
                value: used_mem,
            },
            MetricSample {
                timestamp_secs: ts,
                target: self.node_name.clone(),
                metric_name: "host_memory_total_bytes".into(),
                value: total_mem,
            },
            MetricSample {
                timestamp_secs: ts,
                target: self.node_name.clone(),
                metric_name: "host_memory_percent".into(),
                value: mem_pct,
            },
            MetricSample {
                timestamp_secs: ts,
                target: self.node_name.clone(),
                metric_name: "host_load_1m".into(),
                value: load_one,
            },
        ];

        for mount in &self.disk_mounts {
            if let Some(disk) = find_disk_for_mount(&self.disks, mount) {
                let total = disk.total_space() as f64;
                let avail = disk.available_space() as f64;
                let used = (total - avail).max(0.0);
                let used_pct = if total > 0.0 {
                    (used / total) * 100.0
                } else {
                    0.0
                };
                samples.push(MetricSample {
                    timestamp_secs: ts,
                    target: mount.clone(),
                    metric_name: "disk_used_bytes".into(),
                    value: used,
                });
                samples.push(MetricSample {
                    timestamp_secs: ts,
                    target: mount.clone(),
                    metric_name: "disk_total_bytes".into(),
                    value: total,
                });
                samples.push(MetricSample {
                    timestamp_secs: ts,
                    target: mount.clone(),
                    metric_name: "disk_used_percent".into(),
                    value: used_pct,
                });
            }
        }

        samples
    }

    pub async fn run_loop(
        mut self,
        interval: Duration,
        tx: PrioritySender,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    for sample in self.collect_samples() {
                        let _ = tx.send(IngestEvent::Metric(sample)).await;
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

fn find_disk_for_mount<'a>(disks: &'a Disks, target_mount: &str) -> Option<&'a sysinfo::Disk> {
    // Prefer exact mount point match; otherwise fall back to longest prefix mount (e.g., `/`).
    let mut best: Option<(&sysinfo::Disk, usize)> = None;
    for disk in disks {
        let mp = disk.mount_point().to_string_lossy();
        if mp == target_mount {
            return Some(disk);
        }
        if target_mount.starts_with(mp.as_ref()) {
            let len = mp.len();
            if best.is_none_or(|(_, best_len)| len > best_len) {
                best = Some((disk, len));
            }
        }
    }
    best.map(|(d, _)| d)
}

/// Captures a lightweight JSON snapshot of host memory/CPU and top processes by RSS.
pub fn capture_process_snapshot(top_n: usize) -> serde_json::Value {
    let Ok(mut sys) = System::new() else {
        return json!({"error": "failed to initialize sysinfo"});
    };
    sys.refresh_memory();
    sys.refresh_cpu_usage();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut procs: Vec<(u32, String, u64, f32)> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            (
                pid.as_u32(),
                p.name().to_string_lossy().to_string(),
                p.memory(),
                p.cpu_usage(),
            )
        })
        .collect();
    procs.sort_by_key(|a| std::cmp::Reverse(a.2));
    procs.truncate(top_n);

    let (load_1m, load_5m) = System::load_average()
        .map(|l| (l.one, l.five))
        .unwrap_or((0.0, 0.0));
    json!({
        "host_memory_used_bytes": sys.used_memory(),
        "host_memory_total_bytes": sys.total_memory(),
        "host_cpu_percent": sys.global_cpu_usage(),
        "load_1m": load_1m,
        "load_5m": load_5m,
        "top_processes": procs.into_iter().map(|(pid, name, rss_bytes, cpu)| {
            json!({
                "pid": pid,
                "name": name,
                "rss_bytes": rss_bytes,
                "cpu_percent": cpu,
            })
        }).collect::<Vec<_>>(),
    })
}

/// Returns the current `aegisd` process resident set size (RSS) in bytes, if available.
pub fn current_process_rss_bytes() -> Option<u64> {
    let pid = sysinfo::get_current_pid().ok()?;
    let mut sys = System::new().ok()?;
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid).map(sysinfo::Process::memory)
}

/// Returns host system uptime in seconds, if supported on the current platform.
pub fn host_uptime_secs() -> Option<u64> {
    System::uptime().ok().filter(|&u| u > 0)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpProbeResult {
    pub check_name: String,
    pub target: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: f64,
    pub error: Option<String>,
}

/// Runs periodic and on-demand HTTP healthcheck probes.
#[derive(Clone)]
pub struct HttpHealthProber {
    client: reqwest::Client,
}

impl Default for HttpHealthProber {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpHealthProber {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent("aegisd-health-prober/0.1")
            .build()
            .expect("reqwest HTTP client must build");
        Self { client }
    }

    pub async fn probe_once(&self, check: &HttpCheckConfig) -> HttpProbeResult {
        let target = check.target.clone().unwrap_or_else(|| check.name.clone());
        let start = Instant::now();
        let timeout = Duration::from_millis(check.timeout_ms);

        match self.client.get(&check.url).timeout(timeout).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let latency_ms = start.elapsed().as_secs_f64() * 1_000.0;
                let ok = status == check.expected_status;
                HttpProbeResult {
                    check_name: check.name.clone(),
                    target,
                    ok,
                    status_code: Some(status),
                    latency_ms,
                    error: if ok {
                        None
                    } else {
                        Some(format!(
                            "unexpected HTTP status {status} (expected {})",
                            check.expected_status
                        ))
                    },
                }
            }
            Err(err) => {
                let latency_ms = start.elapsed().as_secs_f64() * 1_000.0;
                HttpProbeResult {
                    check_name: check.name.clone(),
                    target,
                    ok: false,
                    status_code: None,
                    latency_ms,
                    error: Some(err.to_string()),
                }
            }
        }
    }

    pub async fn run_check_loop(
        self,
        check: HttpCheckConfig,
        tx: PrioritySender,
        clock: Arc<dyn Clock>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(Duration::from_secs(check.interval_secs));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let result = self.probe_once(&check).await;
                    let ts = clock.now_unix_secs();
                    debug!(
                        check = %result.check_name,
                        ok = result.ok,
                        latency_ms = result.latency_ms,
                        "http health probe completed"
                    );
                    let _ = tx.send(IngestEvent::Metric(MetricSample {
                        timestamp_secs: ts,
                        target: result.target.clone(),
                        metric_name: format!("http_probe_ok:{}", check.name),
                        value: if result.ok { 1.0 } else { 0.0 },
                    })).await;
                    let _ = tx.send(IngestEvent::Metric(MetricSample {
                        timestamp_secs: ts,
                        target: result.target.clone(),
                        metric_name: format!("http_probe_latency_ms:{}", check.name),
                        value: result.latency_ms,
                    })).await;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::MockClock;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn host_metrics_collector_emits_core_metrics() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let cfg = HostMetricsConfig::default();
        let mut collector = HostMetricsCollector::new("test-node", &cfg, clock);
        let samples = collector.collect_samples();

        assert!(
            samples
                .iter()
                .any(|s| s.metric_name == "host_memory_percent")
        );
        assert!(samples.iter().any(|s| s.metric_name == "host_cpu_percent"));
        assert!(samples.iter().any(|s| s.metric_name == "disk_used_percent"));
        assert!(current_process_rss_bytes().unwrap_or(0) > 0);
    }

    #[tokio::test]
    async fn http_prober_detects_healthy_and_timeout_and_bad_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/fail"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hang"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(400)))
            .mount(&server)
            .await;

        let prober = HttpHealthProber::new();

        let ok = prober
            .probe_once(&HttpCheckConfig {
                name: "ok".into(),
                url: format!("{}/ok", server.uri()),
                interval_secs: 5,
                timeout_ms: 1000,
                expected_status: 200,
                target: Some("api".into()),
            })
            .await;
        assert!(ok.ok);
        assert_eq!(ok.status_code, Some(200));

        let bad = prober
            .probe_once(&HttpCheckConfig {
                name: "fail".into(),
                url: format!("{}/fail", server.uri()),
                interval_secs: 5,
                timeout_ms: 1000,
                expected_status: 200,
                target: Some("api".into()),
            })
            .await;
        assert!(!bad.ok);
        assert_eq!(bad.status_code, Some(503));

        let hung = prober
            .probe_once(&HttpCheckConfig {
                name: "hang".into(),
                url: format!("{}/hang", server.uri()),
                interval_secs: 5,
                timeout_ms: 80,
                expected_status: 200,
                target: Some("api".into()),
            })
            .await;
        assert!(!hung.ok);
        assert!(hung.error.is_some());
    }
}
