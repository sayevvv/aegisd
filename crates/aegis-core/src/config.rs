use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use cron::Schedule;
use serde::{Deserialize, Serialize};

use crate::error::{AegisError, Result};
use crate::event::{DetectorKind, Severity};
use crate::incident::{ActionMode, PlaybookAction};

const FORBIDDEN_SHELL_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "csh",
    "ksh",
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/zsh",
    "/usr/bin/env",
    "env",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AegisConfig {
    pub general: GeneralConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub maintenance_windows: Vec<MaintenanceWindowConfig>,
    #[serde(default)]
    pub drain: DrainConfig,
    #[serde(default)]
    pub sources: SourcesConfig,
    #[serde(default)]
    pub detectors: DetectorsConfig,
    #[serde(default)]
    pub healing: HealingConfig,
    #[serde(default)]
    pub playbooks: Vec<PlaybookConfig>,
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    #[serde(default)]
    pub ai_explainer: AiExplainerConfig,
}

impl AegisConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(content: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(content)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.general.node_name.trim().is_empty() {
            return Err(AegisError::Validation(
                "general.node_name must not be empty".into(),
            ));
        }
        if self.general.db_path.as_os_str().is_empty() {
            return Err(AegisError::Validation(
                "general.db_path must not be empty".into(),
            ));
        }

        if self.storage.metric_retention_hours == 0 {
            return Err(AegisError::Validation(
                "storage.metric_retention_hours must be > 0".into(),
            ));
        }
        if self.storage.incident_retention_days == 0 {
            return Err(AegisError::Validation(
                "storage.incident_retention_days must be > 0".into(),
            ));
        }

        if self.heartbeat.enabled {
            if self.heartbeat.url_env.trim().is_empty() {
                return Err(AegisError::Validation(
                    "heartbeat.url_env must not be empty when heartbeat is enabled".into(),
                ));
            }
            if self.heartbeat.interval_secs == 0 {
                return Err(AegisError::Validation(
                    "heartbeat.interval_secs must be > 0".into(),
                ));
            }
        }

        let mut window_names = HashSet::new();
        for win in &self.maintenance_windows {
            if win.name.trim().is_empty() {
                return Err(AegisError::Validation(
                    "maintenance_windows[].name must not be empty".into(),
                ));
            }
            if !window_names.insert(win.name.as_str()) {
                return Err(AegisError::Validation(format!(
                    "duplicate maintenance window name: {}",
                    win.name
                )));
            }
            if win.duration_mins == 0 {
                return Err(AegisError::Validation(format!(
                    "maintenance window '{}' duration_mins must be > 0",
                    win.name
                )));
            }
            if win.targets.is_empty() {
                return Err(AegisError::Validation(format!(
                    "maintenance window '{}' must specify at least one target",
                    win.name
                )));
            }
            parse_cron_schedule(&win.cron).map_err(|e| {
                AegisError::Validation(format!(
                    "maintenance window '{}' has invalid cron '{}': {e}",
                    win.name, win.cron
                ))
            })?;
        }

        if self.drain.depth < 2 {
            return Err(AegisError::Validation("drain.depth must be >= 2".into()));
        }
        if !(0.0 < self.drain.sim_threshold && self.drain.sim_threshold <= 1.0) {
            return Err(AegisError::Validation(
                "drain.sim_threshold must be in (0.0, 1.0]".into(),
            ));
        }
        if self.drain.max_children == 0 {
            return Err(AegisError::Validation(
                "drain.max_children must be >= 1".into(),
            ));
        }
        if self.drain.max_clusters == 0 {
            return Err(AegisError::Validation(
                "drain.max_clusters must be >= 1".into(),
            ));
        }

        if self.sources.host_metrics.enabled && self.sources.host_metrics.interval_secs == 0 {
            return Err(AegisError::Validation(
                "sources.host_metrics.interval_secs must be > 0".into(),
            ));
        }

        if self.sources.docker.enabled && self.sources.docker.socket.trim().is_empty() {
            return Err(AegisError::Validation(
                "sources.docker.socket must not be empty when docker source is enabled".into(),
            ));
        }

        let mut file_names = HashSet::new();
        for f in &self.sources.files {
            if f.name.trim().is_empty() {
                return Err(AegisError::Validation(
                    "sources.files[].name must not be empty".into(),
                ));
            }
            if !file_names.insert(f.name.as_str()) {
                return Err(AegisError::Validation(format!(
                    "duplicate file source name: {}",
                    f.name
                )));
            }
            if f.path.as_os_str().is_empty() {
                return Err(AegisError::Validation(format!(
                    "file source '{}' path must not be empty",
                    f.name
                )));
            }
        }

        let mut http_names = HashSet::new();
        for check in &self.sources.http_checks {
            if check.name.trim().is_empty() {
                return Err(AegisError::Validation(
                    "sources.http_checks[].name must not be empty".into(),
                ));
            }
            if !http_names.insert(check.name.as_str()) {
                return Err(AegisError::Validation(format!(
                    "duplicate http_check name: {}",
                    check.name
                )));
            }
            if !(check.url.starts_with("http://") || check.url.starts_with("https://")) {
                return Err(AegisError::Validation(format!(
                    "http_check '{}' url must start with http:// or https://",
                    check.name
                )));
            }
            if check.interval_secs == 0 {
                return Err(AegisError::Validation(format!(
                    "http_check '{}' interval_secs must be > 0",
                    check.name
                )));
            }
            if check.timeout_ms == 0 {
                return Err(AegisError::Validation(format!(
                    "http_check '{}' timeout_ms must be > 0",
                    check.name
                )));
            }
            if !(100..=599).contains(&check.expected_status) {
                return Err(AegisError::Validation(format!(
                    "http_check '{}' expected_status must be in 100..=599",
                    check.name
                )));
            }
        }

        if !self.detectors.burst_zscore_threshold.is_finite()
            || self.detectors.burst_zscore_threshold <= 0.0
        {
            return Err(AegisError::Validation(
                "detectors.burst_zscore_threshold must be > 0".into(),
            ));
        }
        if !self.detectors.oom_eta_warn_hours.is_finite()
            || self.detectors.oom_eta_warn_hours <= 0.0
        {
            return Err(AegisError::Validation(
                "detectors.oom_eta_warn_hours must be > 0".into(),
            ));
        }
        if !self.detectors.disk_eta_warn_hours.is_finite()
            || self.detectors.disk_eta_warn_hours <= 0.0
        {
            return Err(AegisError::Validation(
                "detectors.disk_eta_warn_hours must be > 0".into(),
            ));
        }
        if self.detectors.correlation_window_secs == 0 {
            return Err(AegisError::Validation(
                "detectors.correlation_window_secs must be > 0".into(),
            ));
        }

        if self.healing.max_concurrent_actions == 0 {
            return Err(AegisError::Validation(
                "healing.max_concurrent_actions must be >= 1".into(),
            ));
        }
        if self.healing.default_circuit_max_retries == 0 {
            return Err(AegisError::Validation(
                "healing.default_circuit_max_retries must be >= 1".into(),
            ));
        }
        if self.healing.default_circuit_window_secs == 0 {
            return Err(AegisError::Validation(
                "healing.default_circuit_window_secs must be > 0".into(),
            ));
        }
        if self.healing.approval_ttl_secs == 0 {
            return Err(AegisError::Validation(
                "healing.approval_ttl_secs must be > 0".into(),
            ));
        }

        let mut playbook_ids = HashSet::new();
        for pb in &self.playbooks {
            if pb.id.trim().is_empty() {
                return Err(AegisError::Validation(
                    "playbooks[].id must not be empty".into(),
                ));
            }
            if !playbook_ids.insert(pb.id.as_str()) {
                return Err(AegisError::Validation(format!(
                    "duplicate playbook id: {}",
                    pb.id
                )));
            }
            if pb.target_pattern.trim().is_empty() {
                return Err(AegisError::Validation(format!(
                    "playbook '{}' target_pattern must not be empty",
                    pb.id
                )));
            }
            if pb.trigger_detector != "any" {
                DetectorKind::from_str(&pb.trigger_detector).map_err(|_| {
                    AegisError::Validation(format!(
                        "playbook '{}' has invalid trigger_detector '{}'",
                        pb.id, pb.trigger_detector
                    ))
                })?;
            }
            if let Some(ref check_name) = pb.verify_http_check
                && !http_names.contains(check_name.as_str())
            {
                return Err(AegisError::Validation(format!(
                    "playbook '{}' references unknown verify_http_check '{}'",
                    pb.id, check_name
                )));
            }
            validate_playbook_action(&pb.id, &pb.action)?;
        }

        if self.telegram.enabled {
            if self.telegram.bot_token_env.trim().is_empty() {
                return Err(AegisError::Validation(
                    "telegram.bot_token_env must not be empty when telegram is enabled".into(),
                ));
            }
            if self.telegram.allowed_chat_ids.is_empty() {
                return Err(AegisError::Validation(
                    "telegram.allowed_chat_ids must contain at least one chat_id when telegram is enabled".into(),
                ));
            }
        }

        for hook in &self.webhooks {
            if hook.name.trim().is_empty() {
                return Err(AegisError::Validation(
                    "webhooks[].name must not be empty".into(),
                ));
            }
            if hook.url_env.trim().is_empty() {
                return Err(AegisError::Validation(format!(
                    "webhook '{}' url_env must not be empty",
                    hook.name
                )));
            }
        }

        if self.ai_explainer.provider != AiProvider::None {
            if self.ai_explainer.endpoint.trim().is_empty() {
                return Err(AegisError::Validation(
                    "ai_explainer.endpoint must not be empty when provider != none".into(),
                ));
            }
            if self.ai_explainer.model.trim().is_empty() {
                return Err(AegisError::Validation(
                    "ai_explainer.model must not be empty when provider != none".into(),
                ));
            }
            if self.ai_explainer.timeout_secs == 0 {
                return Err(AegisError::Validation(
                    "ai_explainer.timeout_secs must be > 0".into(),
                ));
            }
        }

        Ok(())
    }

    pub fn is_in_maintenance(&self, now: DateTime<Utc>, target: &str) -> Option<&str> {
        self.maintenance_windows
            .iter()
            .find(|w| w.is_active_at(now, target))
            .map(|w| w.name.as_str())
    }

    pub fn match_playbook(&self, detector: DetectorKind, target: &str) -> Option<&PlaybookConfig> {
        let detector_name = detector.as_str();
        // Prefer specific detector matches over wildcard "any".
        self.playbooks
            .iter()
            .find(|pb| {
                pb.trigger_detector == detector_name && target_matches(&pb.target_pattern, target)
            })
            .or_else(|| {
                self.playbooks.iter().find(|pb| {
                    pb.trigger_detector == "any" && target_matches(&pb.target_pattern, target)
                })
            })
    }
}

fn validate_playbook_action(playbook_id: &str, action: &PlaybookAction) -> Result<()> {
    match action {
        PlaybookAction::DockerRestart { timeout_secs } => {
            if *timeout_secs == 0 {
                return Err(AegisError::Validation(format!(
                    "playbook '{playbook_id}' docker_restart timeout_secs must be > 0"
                )));
            }
        }
        PlaybookAction::DockerPruneBuildCache => {}
        PlaybookAction::AllowlistedCommand {
            binary,
            static_args,
            timeout_secs,
        } => {
            if *timeout_secs == 0 {
                return Err(AegisError::Validation(format!(
                    "playbook '{playbook_id}' allowlisted_command timeout_secs must be > 0"
                )));
            }
            if binary.trim().is_empty() || !binary.starts_with('/') {
                return Err(AegisError::Validation(format!(
                    "playbook '{playbook_id}' allowlisted_command binary must be an absolute path"
                )));
            }
            let lower = binary.to_ascii_lowercase();
            let file_name = Path::new(&lower)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if FORBIDDEN_SHELL_BINARIES.contains(&lower.as_str())
                || FORBIDDEN_SHELL_BINARIES.contains(&file_name)
            {
                return Err(AegisError::Validation(format!(
                    "playbook '{playbook_id}' cannot use shell binary '{binary}' in allowlisted_command"
                )));
            }
            if has_shell_metacharacters(binary) {
                return Err(AegisError::Validation(format!(
                    "playbook '{playbook_id}' allowlisted_command binary contains forbidden characters"
                )));
            }
            for arg in static_args {
                if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
                    return Err(AegisError::Validation(format!(
                        "playbook '{playbook_id}' allowlisted_command arg contains control characters"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn has_shell_metacharacters(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '\n' | '\r' | '\0'))
}

/// Simple wildcard matcher supporting `*` and exact match.
pub fn target_matches(pattern: &str, target: &str) -> bool {
    if pattern == "*" || pattern == target {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*')
        && !prefix.contains('*')
    {
        return target.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*')
        && !suffix.contains('*')
    {
        return target.ends_with(suffix);
    }
    false
}

/// Normalizes standard 5-field Unix cron (`min hour dom month dow`) into the
/// 6-field format expected by the `cron` crate (`sec min hour dom month dow`),
/// while also accepting 6- or 7-field expressions directly.
pub fn parse_cron_schedule(expr: &str) -> std::result::Result<Schedule, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    let normalized = match fields.len() {
        5 => format!("0 {}", fields.join(" ")),
        6 | 7 => fields.join(" "),
        n => {
            return Err(format!("expected 5, 6, or 7 cron fields, found {n}"));
        }
    };
    Schedule::from_str(&normalized).map_err(|e| e.to_string())
}

/// Parses human-friendly durations like `30s`, `20m`, `1h`, `2d` into seconds.
pub fn parse_duration_secs(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    if trimmed.len() < 2 {
        return Err(AegisError::InvalidDuration(format!(
            "duration '{input}' must have a number and unit (s, m, h, d)"
        )));
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_str
        .parse()
        .map_err(|_| AegisError::InvalidDuration(format!("invalid number in '{input}'")))?;
    if value == 0 {
        return Err(AegisError::InvalidDuration(
            "duration must be greater than zero".into(),
        ));
    }
    let mult: u64 = match unit {
        "s" | "S" => 1,
        "m" | "M" => 60,
        "h" | "H" => 3_600,
        "d" | "D" => 86_400,
        _ => {
            return Err(AegisError::InvalidDuration(format!(
                "unknown unit '{unit}' in '{input}' (expected s, m, h, or d)"
            )));
        }
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| AegisError::InvalidDuration(format!("duration overflow in '{input}'")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub node_name: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    #[serde(default = "default_warmup_secs")]
    pub warmup_secs: u64,
}

fn default_db_path() -> PathBuf {
    PathBuf::from("/var/lib/aegisd/aegisd.db")
}

fn default_warmup_secs() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_metric_retention_hours")]
    pub metric_retention_hours: u64,
    #[serde(default = "default_incident_retention_days")]
    pub incident_retention_days: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            metric_retention_hours: default_metric_retention_hours(),
            incident_retention_days: default_incident_retention_days(),
        }
    }
}

fn default_metric_retention_hours() -> u64 {
    72
}

fn default_incident_retention_days() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_heartbeat_url_env")]
    pub url_env: String,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub interval_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url_env: default_heartbeat_url_env(),
            interval_secs: default_heartbeat_interval_secs(),
        }
    }
}

fn default_heartbeat_url_env() -> String {
    "AEGIS_HEARTBEAT_URL".into()
}

fn default_heartbeat_interval_secs() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceWindowConfig {
    pub name: String,
    pub cron: String,
    pub duration_mins: u64,
    pub targets: Vec<String>,
}

impl MaintenanceWindowConfig {
    pub fn is_active_at(&self, now: DateTime<Utc>, target: &str) -> bool {
        if !self.targets.iter().any(|t| target_matches(t, target)) {
            return false;
        }
        let Ok(schedule) = parse_cron_schedule(&self.cron) else {
            return false;
        };
        let duration = Duration::minutes(self.duration_mins as i64);
        let cutoff = now - duration;
        schedule
            .after(&cutoff)
            .next()
            .is_some_and(|trigger| trigger <= now)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainConfig {
    #[serde(default = "default_drain_depth")]
    pub depth: usize,
    #[serde(default = "default_drain_sim_threshold")]
    pub sim_threshold: f64,
    #[serde(default = "default_drain_max_children")]
    pub max_children: usize,
    #[serde(default = "default_drain_max_clusters")]
    pub max_clusters: usize,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: default_drain_depth(),
            sim_threshold: default_drain_sim_threshold(),
            max_children: default_drain_max_children(),
            max_clusters: default_drain_max_clusters(),
        }
    }
}

fn default_drain_depth() -> usize {
    4
}

fn default_drain_sim_threshold() -> f64 {
    0.4
}

fn default_drain_max_children() -> usize {
    100
}

fn default_drain_max_clusters() -> usize {
    2000
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourcesConfig {
    #[serde(default)]
    pub host_metrics: HostMetricsConfig,
    #[serde(default)]
    pub docker: DockerSourceConfig,
    #[serde(default)]
    pub files: Vec<FileSourceConfig>,
    #[serde(default)]
    pub http_checks: Vec<HttpCheckConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_host_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_disk_mounts")]
    pub disk_mounts: Vec<String>,
}

impl Default for HostMetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_host_interval(),
            disk_mounts: default_disk_mounts(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_host_interval() -> u64 {
    5
}

fn default_disk_mounts() -> Vec<String> {
    vec!["/".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerSourceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_docker_socket")]
    pub socket: String,
    #[serde(default)]
    pub include_containers: Vec<String>,
    #[serde(default)]
    pub exclude_containers: Vec<String>,
}

impl Default for DockerSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket: default_docker_socket(),
            include_containers: Vec::new(),
            exclude_containers: vec!["aegisd".into()],
        }
    }
}

fn default_docker_socket() -> String {
    "/var/run/docker.sock".into()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    #[default]
    Auto,
    Json,
    Syslog,
    Logfmt,
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSourceConfig {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub format: FileFormat,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCheckConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_http_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_http_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_http_status")]
    pub expected_status: u16,
    #[serde(default)]
    pub target: Option<String>,
}

fn default_http_interval() -> u64 {
    10
}

fn default_http_timeout_ms() -> u64 {
    2000
}

fn default_http_status() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorsConfig {
    #[serde(default = "default_burst_zscore")]
    pub burst_zscore_threshold: f64,
    #[serde(default = "default_novelty_min_severity")]
    pub novelty_min_severity: Severity,
    #[serde(default = "default_oom_eta_hours")]
    pub oom_eta_warn_hours: f64,
    #[serde(default = "default_disk_eta_hours")]
    pub disk_eta_warn_hours: f64,
    #[serde(default = "default_correlation_window")]
    pub correlation_window_secs: u64,
    #[serde(default)]
    pub enable_markov_sequence: bool,
    #[serde(default)]
    pub enable_isolation_forest: bool,
}

impl Default for DetectorsConfig {
    fn default() -> Self {
        Self {
            burst_zscore_threshold: default_burst_zscore(),
            novelty_min_severity: default_novelty_min_severity(),
            oom_eta_warn_hours: default_oom_eta_hours(),
            disk_eta_warn_hours: default_disk_eta_hours(),
            correlation_window_secs: default_correlation_window(),
            enable_markov_sequence: false,
            enable_isolation_forest: false,
        }
    }
}

fn default_burst_zscore() -> f64 {
    4.0
}

fn default_novelty_min_severity() -> Severity {
    Severity::Warn
}

fn default_oom_eta_hours() -> f64 {
    4.0
}

fn default_disk_eta_hours() -> f64 {
    12.0
}

fn default_correlation_window() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealingConfig {
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_actions: usize,
    #[serde(default = "default_cooldown_secs")]
    pub default_cooldown_secs: u64,
    #[serde(default = "default_circuit_max_retries")]
    pub default_circuit_max_retries: u32,
    #[serde(default = "default_circuit_window_secs")]
    pub default_circuit_window_secs: u64,
    #[serde(default = "default_approval_ttl_secs")]
    pub approval_ttl_secs: u64,
}

impl Default for HealingConfig {
    fn default() -> Self {
        Self {
            max_concurrent_actions: default_max_concurrent(),
            default_cooldown_secs: default_cooldown_secs(),
            default_circuit_max_retries: default_circuit_max_retries(),
            default_circuit_window_secs: default_circuit_window_secs(),
            approval_ttl_secs: default_approval_ttl_secs(),
        }
    }
}

fn default_max_concurrent() -> usize {
    1
}

fn default_cooldown_secs() -> u64 {
    300
}

fn default_circuit_max_retries() -> u32 {
    2
}

fn default_circuit_window_secs() -> u64 {
    900
}

fn default_approval_ttl_secs() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookConfig {
    pub id: String,
    pub trigger_detector: String,
    pub target_pattern: String,
    pub mode: ActionMode,
    pub action: PlaybookAction,
    #[serde(default)]
    pub verify_http_check: Option<String>,
    #[serde(default = "default_verify_delay_secs")]
    pub verify_delay_secs: u64,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    #[serde(default)]
    pub circuit_max_retries: Option<u32>,
    #[serde(default)]
    pub circuit_window_secs: Option<u64>,
}

fn default_verify_delay_secs() -> u64 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_telegram_token_env")]
    pub bot_token_env: String,
    #[serde(default)]
    pub allowed_chat_ids: Vec<i64>,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token_env: default_telegram_token_env(),
            allowed_chat_ids: Vec::new(),
            api_base_url: None,
        }
    }
}

fn default_telegram_token_env() -> String {
    "AEGIS_TELEGRAM_BOT_TOKEN".into()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookKind {
    #[default]
    Generic,
    Discord,
    Slack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub name: String,
    #[serde(default)]
    pub kind: WebhookKind,
    pub url_env: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    #[default]
    None,
    Ollama,
    OpenaiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiExplainerConfig {
    #[serde(default)]
    pub provider: AiProvider,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_llm_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_ai_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for AiExplainerConfig {
    fn default() -> Self {
        Self {
            provider: AiProvider::None,
            endpoint: String::new(),
            model: String::new(),
            api_key_env: default_llm_api_key_env(),
            timeout_secs: default_ai_timeout_secs(),
        }
    }
}

fn default_llm_api_key_env() -> String {
    "AEGIS_LLM_API_KEY".into()
}

fn default_ai_timeout_secs() -> u64 {
    15
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn example_config_parses_and_validates() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let cfg = AegisConfig::from_file(path).expect("config.example.toml must be valid");
        assert_eq!(cfg.general.node_name, "vps-prod-01");
        assert_eq!(cfg.playbooks.len(), 4);
        assert_eq!(cfg.detectors.novelty_min_severity, Severity::Warn);
        assert!(!cfg.detectors.enable_markov_sequence);
        assert!(!cfg.detectors.enable_isolation_forest);
    }

    #[test]
    fn rejects_invalid_shell_playbook_action() {
        let toml = r#"
[general]
node_name = "vps-test"
db_path = "/tmp/test.db"

[[playbooks]]
id = "bad-shell"
trigger_detector = "any"
target_pattern = "api"
mode = "auto"
action = { type = "allowlisted_command", binary = "/bin/bash", static_args = ["-c", "echo hi"] }
"#;
        let err = AegisConfig::from_toml_str(toml).expect_err("shell binary must be rejected");
        assert!(err.to_string().contains("cannot use shell binary"));
    }

    #[test]
    fn rejects_relative_allowlisted_binary() {
        let toml = r#"
[general]
node_name = "vps-test"
db_path = "/tmp/test.db"

[[playbooks]]
id = "rel-bin"
trigger_detector = "any"
target_pattern = "api"
mode = "auto"
action = { type = "allowlisted_command", binary = "systemctl", static_args = ["restart", "nginx"] }
"#;
        let err = AegisConfig::from_toml_str(toml).expect_err("relative path must be rejected");
        assert!(err.to_string().contains("absolute path"));
    }

    #[test]
    fn rejects_unknown_verify_http_check() {
        let toml = r#"
[general]
node_name = "vps-test"
db_path = "/tmp/test.db"

[[playbooks]]
id = "pb-1"
trigger_detector = "any"
target_pattern = "api"
mode = "auto"
action = { type = "docker_restart", timeout_secs = 10 }
verify_http_check = "nonexistent"
"#;
        let err = AegisConfig::from_toml_str(toml).expect_err("unknown verify check must fail");
        assert!(err.to_string().contains("nonexistent"));
    }

    #[test]
    fn rejects_enabled_telegram_without_allowed_chats() {
        let toml = r#"
[general]
node_name = "vps-test"
db_path = "/tmp/test.db"

[telegram]
enabled = true
bot_token_env = "TOKEN"
allowed_chat_ids = []
"#;
        let err = AegisConfig::from_toml_str(toml).expect_err("empty allowed_chat_ids must fail");
        assert!(err.to_string().contains("allowed_chat_ids"));
    }

    #[test]
    fn maintenance_window_matches_cron_boundaries() {
        let win = MaintenanceWindowConfig {
            name: "nightly-backup".into(),
            cron: "0 0 * * *".into(),
            duration_mins: 20,
            targets: vec!["postgres".into(), "/var/lib/docker".into()],
        };

        let at_start = Utc.with_ymd_and_hms(2026, 6, 15, 0, 0, 0).unwrap();
        let inside = Utc.with_ymd_and_hms(2026, 6, 15, 0, 19, 59).unwrap();
        let at_end = Utc.with_ymd_and_hms(2026, 6, 15, 0, 20, 0).unwrap();
        let before = Utc.with_ymd_and_hms(2026, 6, 14, 23, 59, 59).unwrap();

        assert!(win.is_active_at(at_start, "postgres"));
        assert!(win.is_active_at(inside, "postgres"));
        assert!(!win.is_active_at(at_end, "postgres"));
        assert!(!win.is_active_at(before, "postgres"));
        assert!(!win.is_active_at(inside, "my-api"));
    }

    #[test]
    fn duration_parser_handles_units_and_errors() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("20m").unwrap(), 1200);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("1d").unwrap(), 86400);
        assert!(parse_duration_secs("0m").is_err());
        assert!(parse_duration_secs("10w").is_err());
        assert!(parse_duration_secs("abc").is_err());
    }

    #[test]
    fn playbook_matching_prefers_specific_detector() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let cfg = AegisConfig::from_file(path).unwrap();

        let pb = cfg
            .match_playbook(DetectorKind::MemoryLeakEta, "my-worker")
            .unwrap();
        assert_eq!(pb.id, "restart-leaking-worker");

        let pb_any = cfg
            .match_playbook(DetectorKind::LogNovelty, "my-api")
            .unwrap();
        assert_eq!(pb_any.id, "observe-api");
    }
}
