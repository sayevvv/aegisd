use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use aegis_core::config::{DockerSourceConfig, FileFormat, target_matches};
use aegis_core::{AegisError, Clock, IngestEvent, LogSourceKind, MetricSample, Result};
use bollard::container::LogOutput;
use bollard::query_parameters::{
    EventsOptionsBuilder, ListContainersOptionsBuilder, LogsOptionsBuilder, StatsOptionsBuilder,
};
use bollard::{ClientVersion, Docker};
use futures_util::StreamExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::backpressure::PrioritySender;
use crate::parser::LogParser;

/// Evaluates include/exclude container rules against a container name (stripping leading `/`).
pub fn should_monitor_container(raw_name: &str, include: &[String], exclude: &[String]) -> bool {
    let name = raw_name.trim_start_matches('/');
    if exclude.iter().any(|pat| target_matches(pat, name)) {
        return false;
    }
    if include.is_empty() {
        return true;
    }
    include.iter().any(|pat| target_matches(pat, name))
}

/// Safe baseline Docker Engine API version supported across Docker 20.10 through 29.x.
const COMPAT_DOCKER_API_VERSION: ClientVersion = ClientVersion {
    major_version: 1,
    minor_version: 41,
};

/// Connects to the configured Docker socket using a broadly compatible baseline API version.
pub fn connect_docker(socket: &str) -> Result<Docker> {
    let target_socket = if socket.is_empty() {
        "/var/run/docker.sock"
    } else {
        socket
    };
    Docker::connect_with_socket(target_socket, 120, &COMPAT_DOCKER_API_VERSION).map_err(|e| {
        AegisError::Ingest(format!(
            "docker socket '{target_socket}' connect error: {e}"
        ))
    })
}

/// Connects to the configured Docker socket and negotiates the daemon's exact API version.
pub async fn connect_docker_negotiated(socket: &str) -> Result<Docker> {
    let client = connect_docker(socket)?;
    match client.clone().negotiate_version().await {
        Ok(negotiated) => Ok(negotiated),
        Err(_) => Ok(client),
    }
}

/// Discovers matching Docker containers and streams their logs, stats, and die events.
pub struct DockerIngestor {
    docker: Docker,
    cfg: DockerSourceConfig,
    tx: PrioritySender,
    clock: Arc<dyn Clock>,
}

impl DockerIngestor {
    pub fn new(cfg: DockerSourceConfig, tx: PrioritySender, clock: Arc<dyn Clock>) -> Result<Self> {
        let docker = connect_docker(&cfg.socket)?;
        Ok(Self::with_client(docker, cfg, tx, clock))
    }

    pub fn with_client(
        docker: Docker,
        cfg: DockerSourceConfig,
        tx: PrioritySender,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            docker,
            cfg,
            tx,
            clock,
        }
    }

    /// Lists running container names matching the include/exclude configuration.
    pub async fn list_monitored_containers(&self) -> Result<Vec<(String, String)>> {
        let opts = ListContainersOptionsBuilder::new().all(false).build();
        let containers = self
            .docker
            .list_containers(Some(opts))
            .await
            .map_err(|e| AegisError::Ingest(format!("docker list_containers failed: {e}")))?;

        let mut matched = Vec::new();
        for c in containers {
            let Some(id) = c.id else { continue };
            let name = c
                .names
                .as_deref()
                .and_then(|ns| ns.first())
                .map(|s| s.trim_start_matches('/').to_string())
                .unwrap_or_else(|| id.chars().take(12).collect());
            if should_monitor_container(
                &name,
                &self.cfg.include_containers,
                &self.cfg.exclude_containers,
            ) {
                matched.push((id, name));
            }
        }
        Ok(matched)
    }

    /// Runs container discovery, log streaming, stats streaming, and container die-event monitoring.
    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        let events_handle = spawn_die_event_watcher(
            self.docker.clone(),
            self.cfg.clone(),
            self.tx.clone(),
            Arc::clone(&self.clock),
            shutdown.clone(),
        );

        let mut active_tasks: HashMap<String, (JoinHandle<()>, JoinHandle<()>)> = HashMap::new();
        let mut discovery_tick = tokio::time::interval(Duration::from_secs(3));

        loop {
            tokio::select! {
                _ = discovery_tick.tick() => {
                    match self.list_monitored_containers().await {
                        Ok(containers) => {
                            let mut seen = HashSet::new();
                            for (id, name) in containers {
                                seen.insert(id.clone());
                                let needs_spawn = match active_tasks.get(&id) {
                                    None => true,
                                    Some((log_h, stats_h)) => log_h.is_finished() || stats_h.is_finished(),
                                };
                                if needs_spawn {
                                    if let Some((old_l, old_s)) = active_tasks.remove(&id) {
                                        old_l.abort();
                                        old_s.abort();
                                    }
                                    info!(container = %name, id = %id, "attaching docker log and stats streams");
                                    let log_h = spawn_log_stream(
                                        self.docker.clone(),
                                        id.clone(),
                                        name.clone(),
                                        self.tx.clone(),
                                        Arc::clone(&self.clock),
                                        shutdown.clone(),
                                    );
                                    let stats_h = spawn_stats_stream(
                                        self.docker.clone(),
                                        id.clone(),
                                        name.clone(),
                                        self.tx.clone(),
                                        Arc::clone(&self.clock),
                                        shutdown.clone(),
                                    );
                                    active_tasks.insert(id, (log_h, stats_h));
                                }
                            }
                            // Drop tasks for stopped containers.
                            active_tasks.retain(|id, (l, s)| {
                                if seen.contains(id) {
                                    true
                                } else {
                                    l.abort();
                                    s.abort();
                                    false
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "docker container discovery failed");
                        }
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        events_handle.abort();
        for (_, (l, s)) in active_tasks {
            l.abort();
            s.abort();
        }
    }
}

fn spawn_log_stream(
    docker: Docker,
    container_id: String,
    container_name: String,
    tx: PrioritySender,
    clock: Arc<dyn Clock>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let parser = LogParser::default();
        let since = clock.now_unix_secs().saturating_sub(2) as i32;
        let opts = LogsOptionsBuilder::new()
            .follow(true)
            .stdout(true)
            .stderr(true)
            .since(since)
            .tail("50")
            .build();
        let mut stream = docker.logs(&container_id, Some(opts));
        let source_name = format!("docker:{container_name}");

        loop {
            tokio::select! {
                maybe_item = stream.next() => {
                    match maybe_item {
                        Some(Ok(output)) => {
                            let bytes = match output {
                                LogOutput::StdOut { message }
                                | LogOutput::StdErr { message }
                                | LogOutput::Console { message }
                                | LogOutput::StdIn { message } => message,
                            };
                            let text = String::from_utf8_lossy(&bytes);
                            for line in text.lines() {
                                if line.trim().is_empty() {
                                    continue;
                                }
                                let event = parser.parse_line(
                                    line,
                                    &source_name,
                                    &container_name,
                                    LogSourceKind::Docker,
                                    FileFormat::Auto,
                                    clock.as_ref(),
                                );
                                let _ = tx.try_send(IngestEvent::Log(event));
                            }
                        }
                        Some(Err(err)) => {
                            debug!(container = %container_name, error = %err, "docker log stream ended with error");
                            break;
                        }
                        None => break,
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_stats_stream(
    docker: Docker,
    container_id: String,
    container_name: String,
    tx: PrioritySender,
    clock: Arc<dyn Clock>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let opts = StatsOptionsBuilder::new()
            .stream(true)
            .one_shot(false)
            .build();
        let mut stream = docker.stats(&container_id, Some(opts));

        loop {
            tokio::select! {
                maybe_stat = stream.next() => {
                    match maybe_stat {
                        Some(Ok(stat)) => {
                            let ts = clock.now_unix_secs();
                            if let Some(mem) = stat.memory_stats {
                                let raw_usage = mem.usage.unwrap_or(0);
                                let cache = mem
                                    .stats
                                    .as_ref()
                                    .and_then(|m| {
                                        m.get("inactive_file")
                                            .or_else(|| m.get("cache"))
                                            .copied()
                                    })
                                    .unwrap_or(0);
                                let working_set = raw_usage.saturating_sub(cache) as f64;
                                let limit = mem.limit.unwrap_or(0) as f64;

                                let _ = tx.send(IngestEvent::Metric(MetricSample {
                                    timestamp_secs: ts,
                                    target: container_name.clone(),
                                    metric_name: "container_memory_bytes".into(),
                                    value: working_set,
                                })).await;

                                if limit > 0.0 {
                                    let _ = tx.send(IngestEvent::Metric(MetricSample {
                                        timestamp_secs: ts,
                                        target: container_name.clone(),
                                        metric_name: "container_memory_limit_bytes".into(),
                                        value: limit,
                                    })).await;
                                    let _ = tx.send(IngestEvent::Metric(MetricSample {
                                        timestamp_secs: ts,
                                        target: container_name.clone(),
                                        metric_name: "container_memory_percent".into(),
                                        value: (working_set / limit) * 100.0,
                                    })).await;
                                }
                            }

                            if let (Some(cpu), Some(precpu)) = (stat.cpu_stats, stat.precpu_stats) {
                                let total_now = cpu.cpu_usage.and_then(|u| u.total_usage).unwrap_or(0);
                                let total_prev = precpu.cpu_usage.and_then(|u| u.total_usage).unwrap_or(0);
                                let sys_now = cpu.system_cpu_usage.unwrap_or(0);
                                let sys_prev = precpu.system_cpu_usage.unwrap_or(0);
                                let cpu_delta = total_now.saturating_sub(total_prev) as f64;
                                let sys_delta = sys_now.saturating_sub(sys_prev) as f64;
                                let online_cpus = cpu.online_cpus.unwrap_or(1).max(1) as f64;
                                let cpu_pct = if sys_delta > 0.0 && cpu_delta > 0.0 {
                                    (cpu_delta / sys_delta) * online_cpus * 100.0
                                } else {
                                    0.0
                                };
                                let _ = tx.send(IngestEvent::Metric(MetricSample {
                                    timestamp_secs: ts,
                                    target: container_name.clone(),
                                    metric_name: "container_cpu_percent".into(),
                                    value: cpu_pct,
                                })).await;
                            }
                        }
                        Some(Err(err)) => {
                            debug!(container = %container_name, error = %err, "docker stats stream ended");
                            break;
                        }
                        None => break,
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_die_event_watcher(
    docker: Docker,
    cfg: DockerSourceConfig,
    tx: PrioritySender,
    clock: Arc<dyn Clock>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("type".into(), vec!["container".into()]);
        filters.insert("event".into(), vec!["die".into()]);

        let opts = EventsOptionsBuilder::new().filters(&filters).build();
        let mut stream = docker.events(Some(opts));

        loop {
            tokio::select! {
                maybe_ev = stream.next() => {
                    match maybe_ev {
                        Some(Ok(ev)) => {
                            let attrs = ev.actor.and_then(|a| a.attributes).unwrap_or_default();
                            let name = attrs
                                .get("name")
                                .cloned()
                                .unwrap_or_else(|| "unknown".into());
                            if !should_monitor_container(&name, &cfg.include_containers, &cfg.exclude_containers) {
                                continue;
                            }
                            let exit_code: f64 = attrs
                                .get("exitCode")
                                .and_then(|s| s.parse::<f64>().ok())
                                .unwrap_or(1.0);
                            if exit_code != 0.0 {
                                let _ = tx.send(IngestEvent::Metric(MetricSample {
                                    timestamp_secs: clock.now_unix_secs(),
                                    target: name,
                                    metric_name: "container_exit_code".into(),
                                    value: exit_code,
                                })).await;
                            }
                        }
                        Some(Err(err)) => {
                            debug!(error = %err, "docker events stream ended");
                            break;
                        }
                        None => break,
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_filtering_respects_include_and_exclude_rules() {
        let include = vec!["my-*".into(), "postgres".into()];
        let exclude = vec!["aegisd".into(), "my-debug".into()];

        assert!(should_monitor_container("/my-api", &include, &exclude));
        assert!(should_monitor_container("postgres", &include, &exclude));
        assert!(!should_monitor_container("/my-debug", &include, &exclude));
        assert!(!should_monitor_container("aegisd", &include, &exclude));
        assert!(!should_monitor_container("nginx", &include, &exclude));

        // Empty include list monitors everything not excluded.
        assert!(should_monitor_container("nginx", &[], &exclude));
        assert!(!should_monitor_container("aegisd", &[], &exclude));
    }
}
