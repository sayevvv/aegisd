#![forbid(unsafe_code)]

pub mod clock;
pub mod config;
pub mod error;
pub mod event;
pub mod incident;

pub use clock::{Clock, MockClock, SystemClock};
pub use config::AegisConfig;
pub use error::{AegisError, Result};
pub use event::{
    AnomalySignal, DetectorKind, IncidentSeverity, IngestEvent, LogEvent, LogSourceKind,
    MetricSample, Severity,
};
pub use incident::{
    ActionMode, ApprovalRequest, ApprovalStatus, ForensicBundle, HealingAuditEntry, HealingOutcome,
    Incident, IncidentState, PlaybookAction,
};
