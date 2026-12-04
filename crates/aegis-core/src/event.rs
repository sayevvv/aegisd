use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::AegisError;

/// Log severity level ordered from least severe to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }

    pub fn is_high_priority(self) -> bool {
        self >= Self::Warn
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" | "notice" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" | "err" => Ok(Self::Error),
            "fatal" | "crit" | "critical" | "alert" | "emerg" | "panic" => Ok(Self::Fatal),
            other => Err(AegisError::Validation(format!(
                "unknown severity level: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSourceKind {
    File,
    Docker,
    Internal,
}

/// Normalized log event emitted by ingestion sources after secret redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent {
    pub timestamp_ms: i64,
    pub source: String,
    pub target: String,
    pub source_kind: LogSourceKind,
    pub severity: Severity,
    pub message: String,
    pub fields: BTreeMap<String, String>,
}

/// Numeric telemetry point collected from host metrics, Docker stats, or HTTP probes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    pub timestamp_secs: i64,
    pub target: String,
    pub metric_name: String,
    pub value: f64,
}

/// Unified event passed through the priority backpressure channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IngestEvent {
    Log(LogEvent),
    Metric(MetricSample),
}

impl IngestEvent {
    pub fn is_high_priority(&self) -> bool {
        match self {
            Self::Metric(_) => true,
            Self::Log(log) => log.severity.is_high_priority(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorKind {
    LogNovelty,
    LogBurst,
    MemoryLeakEta,
    DiskFullEta,
    HttpProbeFailed,
    ContainerExit,
    MarkovSequence,
    IsolationForest,
}

impl DetectorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LogNovelty => "log_novelty",
            Self::LogBurst => "log_burst",
            Self::MemoryLeakEta => "memory_leak_eta",
            Self::DiskFullEta => "disk_full_eta",
            Self::HttpProbeFailed => "http_probe_failed",
            Self::ContainerExit => "container_exit",
            Self::MarkovSequence => "markov_sequence",
            Self::IsolationForest => "isolation_forest",
        }
    }
}

impl fmt::Display for DetectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DetectorKind {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "log_novelty" => Ok(Self::LogNovelty),
            "log_burst" => Ok(Self::LogBurst),
            "memory_leak_eta" => Ok(Self::MemoryLeakEta),
            "disk_full_eta" => Ok(Self::DiskFullEta),
            "http_probe_failed" => Ok(Self::HttpProbeFailed),
            "container_exit" => Ok(Self::ContainerExit),
            "markov_sequence" => Ok(Self::MarkovSequence),
            "isolation_forest" => Ok(Self::IsolationForest),
            other => Err(AegisError::Validation(format!(
                "unknown detector kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IncidentSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl IncidentSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for IncidentSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IncidentSeverity {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(AegisError::Validation(format!(
                "unknown incident severity: {other}"
            ))),
        }
    }
}

/// Signal emitted by Layer 1 detectors into the Incident Correlator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalySignal {
    pub timestamp_secs: i64,
    pub target: String,
    pub detector: DetectorKind,
    pub severity: IncidentSeverity,
    pub score: f64,
    pub pattern_hash: String,
    pub summary: String,
    pub evidence: Vec<String>,
}
