use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use aegis_core::{Clock, ForensicBundle, Result};
use aegis_ingest::SecretRedactor;
use aegis_ingest::host_metrics::capture_process_snapshot;
use aegis_store::AegisStore;
use bollard::Docker;
use bollard::query_parameters::InspectContainerOptionsBuilder;
use serde_json::Value;

const DEFAULT_RING_CAPACITY: usize = 100;

/// Type-enforced proof that redacted forensic evidence has been captured and
/// persisted to SQLite BEFORE a healing action is permitted to execute.
///
/// The private `_sealed` field makes it impossible for external crates or other
/// modules in `aegis-heal` to construct a receipt without calling `capture_and_persist`.
#[derive(Debug, Clone)]
pub struct ForensicReceipt {
    incident_id: String,
    snapshot_id: i64,
    captured_at: i64,
    _sealed: (),
}

impl ForensicReceipt {
    pub fn incident_id(&self) -> &str {
        &self.incident_id
    }

    pub fn snapshot_id(&self) -> i64 {
        self.snapshot_id
    }

    pub fn captured_at(&self) -> i64 {
        self.captured_at
    }
}

/// Bounded per-target ring buffer holding recent redacted log lines for immediate
/// capture-before-heal forensic snapshots.
#[derive(Debug, Default)]
pub struct LogRingBuffer {
    capacity_per_target: usize,
    buffers: HashMap<String, VecDeque<String>>,
}

impl LogRingBuffer {
    pub fn new(capacity_per_target: usize) -> Self {
        Self {
            capacity_per_target: capacity_per_target.max(10),
            buffers: HashMap::new(),
        }
    }

    pub fn push(&mut self, target: &str, line: String) {
        let cap = if self.capacity_per_target == 0 {
            DEFAULT_RING_CAPACITY
        } else {
            self.capacity_per_target
        };
        let buf = self
            .buffers
            .entry(target.to_string())
            .or_insert_with(|| VecDeque::with_capacity(cap));
        if buf.len() >= cap {
            buf.pop_front();
        }
        buf.push_back(line);
    }

    pub fn recent(&self, target: &str, limit: usize) -> Vec<String> {
        let Some(buf) = self.buffers.get(target) else {
            return Vec::new();
        };
        let skip = buf.len().saturating_sub(limit);
        buf.iter().skip(skip).cloned().collect()
    }
}

/// Captures redacted logs, process snapshot, metric context, and optional Docker
/// container inspect output, persists the bundle to SQLite, and returns a sealed
/// `ForensicReceipt` required by the healing executor.
pub async fn capture_and_persist(
    incident_id: &str,
    target: &str,
    recent_logs: Vec<String>,
    metric_context: Value,
    docker: Option<&Docker>,
    store: &AegisStore,
    clock: &Arc<dyn Clock>,
) -> Result<(ForensicBundle, ForensicReceipt)> {
    let redactor = SecretRedactor;
    let redacted_logs: Vec<String> = recent_logs
        .into_iter()
        .map(|l| redactor.redact(&l).into_owned())
        .collect();

    let process_snapshot = capture_process_snapshot(10);

    let docker_inspect = match docker {
        Some(client) => inspect_container_redacted(client, target, &redactor).await,
        None => None,
    };

    let captured_at = clock.now_unix_secs();
    let bundle = ForensicBundle {
        incident_id: incident_id.to_string(),
        captured_at,
        recent_logs: redacted_logs,
        process_snapshot,
        metric_context,
        docker_inspect,
        ai_explanation: None,
    };

    let snapshot_id = store.insert_forensic_snapshot(&bundle)?;
    let receipt = ForensicReceipt {
        incident_id: incident_id.to_string(),
        snapshot_id,
        captured_at,
        _sealed: (),
    };

    Ok((bundle, receipt))
}

async fn inspect_container_redacted(
    docker: &Docker,
    target: &str,
    redactor: &SecretRedactor,
) -> Option<Value> {
    let opts = InspectContainerOptionsBuilder::new().size(false).build();
    let inspect = docker.inspect_container(target, Some(opts)).await.ok()?;
    let raw_json = serde_json::to_string(&inspect).ok()?;
    let redacted_json = redactor.redact(&raw_json);
    serde_json::from_str(&redacted_json).ok()
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, Incident, IncidentSeverity, IncidentState, MockClock};
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn capture_and_persist_redacts_secrets_and_returns_sealed_receipt() {
        let store = AegisStore::open_in_memory().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::new(1_700_000_000));

        let incident = Incident {
            id: Incident::new_id(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            target: "api".into(),
            detector: DetectorKind::LogNovelty,
            severity: IncidentSeverity::High,
            state: IncidentState::Opened,
            summary: "panic".into(),
            pattern_hash: "p1".into(),
            anomaly_score: 9.0,
            playbook_id: None,
            retry_count: 0,
        };
        store.insert_incident(&incident).unwrap();

        let (bundle, receipt) = capture_and_persist(
            &incident.id,
            "api",
            vec!["ERROR failed with Authorization: Bearer super_secret_xyz".into()],
            json!({"rss_mb": 42}),
            None,
            &store,
            &clock,
        )
        .await
        .unwrap();

        assert_eq!(receipt.incident_id(), incident.id);
        assert!(receipt.snapshot_id() > 0);
        assert!(bundle.recent_logs[0].contains("[REDACTED]"));
        assert!(!bundle.recent_logs[0].contains("super_secret_xyz"));

        let stored = store.get_forensic_snapshot(&incident.id).unwrap().unwrap();
        assert_eq!(stored.recent_logs, bundle.recent_logs);
    }
}
