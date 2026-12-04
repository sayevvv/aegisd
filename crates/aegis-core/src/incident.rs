use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AegisError;
use crate::event::{DetectorKind, IncidentSeverity};

/// Execution mode governing a remediation playbook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionMode {
    Observe,
    Approve,
    Auto,
}

impl ActionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Approve => "approve",
            Self::Auto => "auto",
        }
    }
}

impl fmt::Display for ActionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted lifecycle state of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Opened,
    AwaitingApproval,
    Healing,
    Cooldown,
    Escalated,
    Resolved,
}

impl IncidentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Healing => "healing",
            Self::Cooldown => "cooldown",
            Self::Escalated => "escalated",
            Self::Resolved => "resolved",
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Resolved)
    }
}

impl fmt::Display for IncidentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IncidentState {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "opened" => Ok(Self::Opened),
            "awaiting_approval" => Ok(Self::AwaitingApproval),
            "healing" => Ok(Self::Healing),
            "cooldown" => Ok(Self::Cooldown),
            "escalated" => Ok(Self::Escalated),
            "resolved" => Ok(Self::Resolved),
            other => Err(AegisError::Validation(format!(
                "unknown incident state: {other}"
            ))),
        }
    }
}

/// Static remediation actions defined strictly in `config.toml`.
/// Log content is never interpolated into commands or arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PlaybookAction {
    DockerRestart {
        #[serde(default = "default_restart_timeout_secs")]
        timeout_secs: u64,
    },
    DockerPruneBuildCache,
    AllowlistedCommand {
        binary: String,
        #[serde(default)]
        static_args: Vec<String>,
        #[serde(default = "default_cmd_timeout_secs")]
        timeout_secs: u64,
    },
}

fn default_restart_timeout_secs() -> u64 {
    30
}

fn default_cmd_timeout_secs() -> u64 {
    30
}

impl PlaybookAction {
    pub fn action_type_name(&self) -> &'static str {
        match self {
            Self::DockerRestart { .. } => "docker_restart",
            Self::DockerPruneBuildCache => "docker_prune_build_cache",
            Self::AllowlistedCommand { .. } => "allowlisted_command",
        }
    }
}

/// Persisted incident record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub target: String,
    pub detector: DetectorKind,
    pub severity: IncidentSeverity,
    pub state: IncidentState,
    pub summary: String,
    pub pattern_hash: String,
    pub anomaly_score: f64,
    pub playbook_id: Option<String>,
    pub retry_count: u32,
}

impl Incident {
    pub fn new_id() -> String {
        Uuid::now_v7().to_string()
    }
}

/// Redacted forensic evidence captured before any healing action runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForensicBundle {
    pub incident_id: String,
    pub captured_at: i64,
    pub recent_logs: Vec<String>,
    pub process_snapshot: serde_json::Value,
    pub metric_context: serde_json::Value,
    pub docker_inspect: Option<serde_json::Value>,
    pub ai_explanation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealingOutcome {
    Success,
    Failed,
    VerifyFailed,
    BlockedCircuit,
}

impl HealingOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::VerifyFailed => "verify_failed",
            Self::BlockedCircuit => "blocked_circuit",
        }
    }
}

impl fmt::Display for HealingOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HealingOutcome {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "success" => Ok(Self::Success),
            "failed" => Ok(Self::Failed),
            "verify_failed" => Ok(Self::VerifyFailed),
            "blocked_circuit" => Ok(Self::BlockedCircuit),
            other => Err(AegisError::Validation(format!(
                "unknown healing outcome: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealingAuditEntry {
    pub id: i64,
    pub incident_id: String,
    pub executed_at: i64,
    pub playbook_id: String,
    pub action_type: String,
    pub dry_run: bool,
    pub approved_by: Option<String>,
    pub outcome: HealingOutcome,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Snoozed,
    MarkedNormal,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Snoozed => "snoozed",
            Self::MarkedNormal => "marked_normal",
            Self::Expired => "expired",
        }
    }
}

impl FromStr for ApprovalStatus {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "snoozed" => Ok(Self::Snoozed),
            "marked_normal" => Ok(Self::MarkedNormal),
            "expired" => Ok(Self::Expired),
            other => Err(AegisError::Validation(format!(
                "unknown approval status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub nonce: String,
    pub incident_id: String,
    pub playbook_id: String,
    pub pattern_hash: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub status: ApprovalStatus,
}
