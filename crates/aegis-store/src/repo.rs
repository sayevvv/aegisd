use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};

use aegis_core::{
    AegisError, ApprovalRequest, ApprovalStatus, DetectorKind, ForensicBundle, HealingAuditEntry,
    HealingOutcome, Incident, IncidentSeverity, IncidentState, MetricSample, Result,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::migrations::{apply_migrations, configure_readonly_connection};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffset {
    pub path: String,
    pub inode: u64,
    pub byte_offset: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogTemplateRecord {
    pub id: i64,
    pub source: String,
    pub template_hash: String,
    pub template_text: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub total_count: u64,
    pub ewma_rate: f64,
    pub ewma_var: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedPattern {
    pub id: i64,
    pub target: String,
    pub detector: String,
    pub pattern_hash: String,
    pub reason: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSnooze {
    pub id: i64,
    pub target: String,
    pub reason: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome {
    Claimed(ApprovalRequest),
    NotFound,
    Expired,
    AlreadyUsed(ApprovalStatus),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneStats {
    pub metrics_deleted: usize,
    pub incidents_deleted: usize,
    pub snoozes_deleted: usize,
    pub suppressions_deleted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentHealingAudit {
    pub id: i64,
    pub incident_id: String,
    pub target: String,
    pub executed_at: i64,
    pub playbook_id: String,
    pub action_type: String,
    pub dry_run: bool,
    pub approved_by: Option<String>,
    pub outcome: HealingOutcome,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStats {
    pub templates_count: u64,
    pub active_incidents_count: u64,
    pub total_incidents_count: u64,
    pub suppressed_patterns_count: u64,
    pub active_snoozes_count: u64,
    pub metric_samples_count: u64,
}

/// Thread-safe handle to the SQLite WAL store.
#[derive(Clone)]
pub struct AegisStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for AegisStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AegisStore").finish_non_exhaustive()
    }
}

fn map_sql_err(err: rusqlite::Error) -> AegisError {
    AegisError::Storage(err.to_string())
}

impl AegisStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).map_err(map_sql_err)?;
        apply_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path.as_ref(), flags).map_err(map_sql_err)?;
        configure_readonly_connection(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_sql_err)?;
        apply_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| AegisError::Storage("SQLite connection mutex poisoned".into()))
    }

    // -------------------------------------------------------------------------
    // File offsets
    // -------------------------------------------------------------------------

    pub fn get_file_offset(&self, path: &str) -> Result<Option<FileOffset>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT path, inode, byte_offset, updated_at FROM file_offsets WHERE path = ?1",
                params![path],
                |r| {
                    Ok(FileOffset {
                        path: r.get(0)?,
                        inode: r.get::<_, i64>(1)? as u64,
                        byte_offset: r.get::<_, i64>(2)? as u64,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(map_sql_err)?;
        Ok(row)
    }

    pub fn upsert_file_offset(
        &self,
        path: &str,
        inode: u64,
        byte_offset: u64,
        updated_at: i64,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO file_offsets (path, inode, byte_offset, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(path) DO UPDATE SET
               inode = excluded.inode,
               byte_offset = excluded.byte_offset,
               updated_at = excluded.updated_at",
            params![path, inode as i64, byte_offset as i64, updated_at],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Log templates + FTS5 search
    // -------------------------------------------------------------------------

    pub fn upsert_log_template(&self, rec: &LogTemplateRecord) -> Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO log_templates
                (source, template_hash, template_text, first_seen, last_seen, total_count, ewma_rate, ewma_var)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(source, template_hash) DO UPDATE SET
                template_text = excluded.template_text,
                last_seen = excluded.last_seen,
                total_count = excluded.total_count,
                ewma_rate = excluded.ewma_rate,
                ewma_var = excluded.ewma_var",
            params![
                rec.source,
                rec.template_hash,
                rec.template_text,
                rec.first_seen,
                rec.last_seen,
                rec.total_count as i64,
                rec.ewma_rate,
                rec.ewma_var,
            ],
        )
        .map_err(map_sql_err)?;

        let id: i64 = conn
            .query_row(
                "SELECT id FROM log_templates WHERE source = ?1 AND template_hash = ?2",
                params![rec.source, rec.template_hash],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        Ok(id)
    }

    pub fn list_log_templates(&self, limit: usize) -> Result<Vec<LogTemplateRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, source, template_hash, template_text, first_seen, last_seen,
                        total_count, ewma_rate, ewma_var
                 FROM log_templates
                 ORDER BY total_count DESC, last_seen DESC
                 LIMIT ?1",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![limit as i64], map_log_template_row)
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    pub fn load_all_log_templates(&self) -> Result<Vec<LogTemplateRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, source, template_hash, template_text, first_seen, last_seen,
                        total_count, ewma_rate, ewma_var
                 FROM log_templates
                 ORDER BY last_seen ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], map_log_template_row)
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    pub fn search_log_templates_fts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<LogTemplateRecord>> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return self.list_log_templates(limit);
        }
        // Quote each token so punctuation in queries never triggers FTS5 syntax errors.
        let safe_query = trimmed
            .split_whitespace()
            .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" ");

        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT t.id, t.source, t.template_hash, t.template_text, t.first_seen,
                        t.last_seen, t.total_count, t.ewma_rate, t.ewma_var
                 FROM log_templates_fts f
                 JOIN log_templates t ON t.id = f.rowid
                 WHERE log_templates_fts MATCH ?1
                 ORDER BY bm25(log_templates_fts), t.total_count DESC
                 LIMIT ?2",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![safe_query, limit as i64], map_log_template_row)
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        if !rows.is_empty() {
            return Ok(rows);
        }

        // Fall back to matching the source name or substring if FTS5 had no token match
        // (e.g., user searches for a container name like "deadlock" or "nginx").
        let like_pattern = format!("%{trimmed}%");
        let mut fallback = conn
            .prepare(
                "SELECT id, source, template_hash, template_text, first_seen,
                        last_seen, total_count, ewma_rate, ewma_var
                 FROM log_templates
                 WHERE source LIKE ?1 OR template_text LIKE ?1
                 ORDER BY total_count DESC, last_seen DESC
                 LIMIT ?2",
            )
            .map_err(map_sql_err)?;
        let fallback_rows = fallback
            .query_map(params![like_pattern, limit as i64], map_log_template_row)
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(fallback_rows)
    }

    // -------------------------------------------------------------------------
    // Suppressed patterns (Human-in-the-loop [Mark Normal])
    // -------------------------------------------------------------------------

    pub fn add_suppressed_pattern(
        &self,
        target: &str,
        detector: &str,
        pattern_hash: &str,
        reason: Option<&str>,
        created_at: i64,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO suppressed_patterns
                (target, detector, pattern_hash, reason, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(target, detector, pattern_hash) DO UPDATE SET
                reason = excluded.reason,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at",
            params![
                target,
                detector,
                pattern_hash,
                reason,
                created_at,
                expires_at
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn is_pattern_suppressed(
        &self,
        target: &str,
        detector: &str,
        pattern_hash: &str,
        now_secs: i64,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM suppressed_patterns
                 WHERE (target = ?1 OR target = '*')
                   AND (detector = ?2 OR detector = '*')
                   AND pattern_hash = ?3
                   AND (expires_at IS NULL OR expires_at > ?4)
                 LIMIT 1",
                params![target, detector, pattern_hash, now_secs],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;
        Ok(found.is_some())
    }

    pub fn list_suppressed_patterns(&self, now_secs: i64) -> Result<Vec<SuppressedPattern>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, target, detector, pattern_hash, reason, created_at, expires_at
                 FROM suppressed_patterns
                 WHERE expires_at IS NULL OR expires_at > ?1
                 ORDER BY created_at DESC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![now_secs], |r| {
                Ok(SuppressedPattern {
                    id: r.get(0)?,
                    target: r.get(1)?,
                    detector: r.get(2)?,
                    pattern_hash: r.get(3)?,
                    reason: r.get(4)?,
                    created_at: r.get(5)?,
                    expires_at: r.get(6)?,
                })
            })
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    // -------------------------------------------------------------------------
    // Active snoozes (`aegisd snooze` + Telegram [Snooze 1h])
    // -------------------------------------------------------------------------

    pub fn add_snooze(
        &self,
        target: &str,
        reason: Option<&str>,
        created_at: i64,
        expires_at: i64,
    ) -> Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO active_snoozes (target, reason, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![target, reason, created_at, expires_at],
        )
        .map_err(map_sql_err)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn is_snoozed(&self, target: &str, now_secs: i64) -> Result<bool> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM active_snoozes
                 WHERE (target = ?1 OR target = '*')
                   AND expires_at > ?2
                 LIMIT 1",
                params![target, now_secs],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;
        Ok(found.is_some())
    }

    pub fn list_active_snoozes(&self, now_secs: i64) -> Result<Vec<ActiveSnooze>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, target, reason, created_at, expires_at
                 FROM active_snoozes
                 WHERE expires_at > ?1
                 ORDER BY expires_at ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![now_secs], |r| {
                Ok(ActiveSnooze {
                    id: r.get(0)?,
                    target: r.get(1)?,
                    reason: r.get(2)?,
                    created_at: r.get(3)?,
                    expires_at: r.get(4)?,
                })
            })
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    // -------------------------------------------------------------------------
    // Metrics
    // -------------------------------------------------------------------------

    pub fn insert_metric_sample(&self, sample: &MetricSample) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO metric_samples (ts, target, metric_name, value)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sample.timestamp_secs,
                sample.target,
                sample.metric_name,
                sample.value
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn insert_metric_batch(&self, samples: &[MetricSample]) -> Result<()> {
        if samples.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO metric_samples (ts, target, metric_name, value)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(map_sql_err)?;
            for s in samples {
                stmt.execute(params![s.timestamp_secs, s.target, s.metric_name, s.value])
                    .map_err(map_sql_err)?;
            }
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    pub fn get_metric_series(
        &self,
        target: &str,
        metric_name: &str,
        since_secs: i64,
        limit: usize,
    ) -> Result<Vec<MetricSample>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT ts, target, metric_name, value FROM (
                     SELECT ts, target, metric_name, value
                     FROM metric_samples
                     WHERE target = ?1 AND metric_name = ?2 AND ts >= ?3
                     ORDER BY ts DESC
                     LIMIT ?4
                 ) ORDER BY ts ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(
                params![target, metric_name, since_secs, limit as i64],
                |r| {
                    Ok(MetricSample {
                        timestamp_secs: r.get(0)?,
                        target: r.get(1)?,
                        metric_name: r.get(2)?,
                        value: r.get(3)?,
                    })
                },
            )
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    pub fn list_metric_keys(&self) -> Result<Vec<(String, String)>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT target, metric_name
                 FROM metric_samples
                 ORDER BY target ASC, metric_name ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    /// Returns the most recent sample for each `(target, metric_name)` observed since `since_secs`.
    pub fn latest_metrics_snapshot(&self, since_secs: i64) -> Result<Vec<MetricSample>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT m.ts, m.target, m.metric_name, m.value
                 FROM metric_samples m
                 INNER JOIN (
                     SELECT target, metric_name, MAX(id) AS max_id
                     FROM metric_samples
                     WHERE ts >= ?1
                     GROUP BY target, metric_name
                 ) latest ON m.id = latest.max_id
                 ORDER BY m.target ASC, m.metric_name ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![since_secs], |r| {
                Ok(MetricSample {
                    timestamp_secs: r.get(0)?,
                    target: r.get(1)?,
                    metric_name: r.get(2)?,
                    value: r.get(3)?,
                })
            })
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    pub fn delete_snooze(&self, id: i64) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn
            .execute("DELETE FROM active_snoozes WHERE id = ?1", params![id])
            .map_err(map_sql_err)?;
        Ok(changed > 0)
    }

    pub fn delete_suppressed_pattern(&self, id: i64) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn
            .execute("DELETE FROM suppressed_patterns WHERE id = ?1", params![id])
            .map_err(map_sql_err)?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // Incidents, Forensics, Audit Logs
    // -------------------------------------------------------------------------

    pub fn insert_incident(&self, incident: &Incident) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO incidents
                (id, created_at, updated_at, target, detector, severity, state,
                 summary, pattern_hash, anomaly_score, playbook_id, retry_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                incident.id,
                incident.created_at,
                incident.updated_at,
                incident.target,
                incident.detector.as_str(),
                incident.severity.as_str(),
                incident.state.as_str(),
                incident.summary,
                incident.pattern_hash,
                incident.anomaly_score,
                incident.playbook_id,
                incident.retry_count as i64,
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn update_incident_state(
        &self,
        id: &str,
        state: IncidentState,
        updated_at: i64,
        retry_count: u32,
        playbook_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE incidents
             SET state = ?1,
                 updated_at = ?2,
                 retry_count = ?3,
                 playbook_id = COALESCE(?4, playbook_id)
             WHERE id = ?5",
            params![
                state.as_str(),
                updated_at,
                retry_count as i64,
                playbook_id,
                id
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn get_incident(&self, id: &str) -> Result<Option<Incident>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, created_at, updated_at, target, detector, severity, state,
                        summary, pattern_hash, anomaly_score, playbook_id, retry_count
                 FROM incidents WHERE id = ?1",
                params![id],
                map_incident_row,
            )
            .optional()
            .map_err(map_sql_err)?;
        row.transpose()
    }

    pub fn list_incidents(
        &self,
        state_filter: Option<IncidentState>,
        target_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Incident>> {
        let conn = self.lock()?;
        let state_str = state_filter.map(|s| s.as_str().to_string());
        let mut stmt = conn
            .prepare(
                "SELECT id, created_at, updated_at, target, detector, severity, state,
                        summary, pattern_hash, anomaly_score, playbook_id, retry_count
                 FROM incidents
                 WHERE (?1 IS NULL OR state = ?1)
                   AND (?2 IS NULL OR target = ?2)
                 ORDER BY created_at DESC
                 LIMIT ?3",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(
                params![state_str, target_filter, limit as i64],
                map_incident_row,
            )
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        rows.into_iter().collect()
    }

    pub fn insert_forensic_snapshot(&self, bundle: &ForensicBundle) -> Result<i64> {
        let recent_logs_json = serde_json::to_string(&bundle.recent_logs)?;
        let process_snapshot_json = serde_json::to_string(&bundle.process_snapshot)?;
        let metric_context_json = serde_json::to_string(&bundle.metric_context)?;
        let docker_inspect_json = bundle
            .docker_inspect
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO forensic_snapshots
                (incident_id, captured_at, recent_logs_json, process_snapshot_json,
                 metric_context_json, docker_inspect_json, ai_explanation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                bundle.incident_id,
                bundle.captured_at,
                recent_logs_json,
                process_snapshot_json,
                metric_context_json,
                docker_inspect_json,
                bundle.ai_explanation,
            ],
        )
        .map_err(map_sql_err)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_forensic_snapshot(&self, incident_id: &str) -> Result<Option<ForensicBundle>> {
        struct RawForensicRow {
            incident_id: String,
            captured_at: i64,
            recent_logs_json: String,
            process_snapshot_json: String,
            metric_context_json: String,
            docker_inspect_json: Option<String>,
            ai_explanation: Option<String>,
        }

        let conn = self.lock()?;
        let raw = conn
            .query_row(
                "SELECT incident_id, captured_at, recent_logs_json, process_snapshot_json,
                        metric_context_json, docker_inspect_json, ai_explanation
                 FROM forensic_snapshots
                 WHERE incident_id = ?1
                 ORDER BY id DESC
                 LIMIT 1",
                params![incident_id],
                |r| {
                    Ok(RawForensicRow {
                        incident_id: r.get(0)?,
                        captured_at: r.get(1)?,
                        recent_logs_json: r.get(2)?,
                        process_snapshot_json: r.get(3)?,
                        metric_context_json: r.get(4)?,
                        docker_inspect_json: r.get(5)?,
                        ai_explanation: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        match raw {
            None => Ok(None),
            Some(row) => Ok(Some(ForensicBundle {
                incident_id: row.incident_id,
                captured_at: row.captured_at,
                recent_logs: serde_json::from_str(&row.recent_logs_json)?,
                process_snapshot: serde_json::from_str(&row.process_snapshot_json)?,
                metric_context: serde_json::from_str(&row.metric_context_json)?,
                docker_inspect: row
                    .docker_inspect_json
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()?,
                ai_explanation: row.ai_explanation,
            })),
        }
    }

    pub fn update_forensic_ai_explanation(
        &self,
        incident_id: &str,
        explanation: &str,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE forensic_snapshots
             SET ai_explanation = ?1
             WHERE incident_id = ?2",
            params![explanation, incident_id],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn insert_healing_audit(&self, entry: &HealingAuditEntry) -> Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO healing_audit_log
                (incident_id, executed_at, playbook_id, action_type, dry_run,
                 approved_by, outcome, details)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.incident_id,
                entry.executed_at,
                entry.playbook_id,
                entry.action_type,
                if entry.dry_run { 1 } else { 0 },
                entry.approved_by,
                entry.outcome.as_str(),
                entry.details,
            ],
        )
        .map_err(map_sql_err)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_healing_audit(&self, incident_id: &str) -> Result<Vec<HealingAuditEntry>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, incident_id, executed_at, playbook_id, action_type, dry_run,
                        approved_by, outcome, details
                 FROM healing_audit_log
                 WHERE incident_id = ?1
                 ORDER BY executed_at ASC, id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![incident_id], |r| {
                let outcome_str: String = r.get(7)?;
                let dry_run_int: i64 = r.get(5)?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    dry_run_int != 0,
                    r.get::<_, Option<String>>(6)?,
                    outcome_str,
                    r.get::<_, Option<String>>(8)?,
                ))
            })
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;

        rows.into_iter()
            .map(
                |(
                    id,
                    incident_id,
                    executed_at,
                    playbook_id,
                    action_type,
                    dry_run,
                    approved_by,
                    outcome_str,
                    details,
                )| {
                    Ok(HealingAuditEntry {
                        id,
                        incident_id,
                        executed_at,
                        playbook_id,
                        action_type,
                        dry_run,
                        approved_by,
                        outcome: HealingOutcome::from_str(&outcome_str)?,
                        details,
                    })
                },
            )
            .collect()
    }

    pub fn list_recent_healing_audits(&self, limit: usize) -> Result<Vec<RecentHealingAudit>> {
        struct RawRecentAudit {
            id: i64,
            incident_id: String,
            target: String,
            executed_at: i64,
            playbook_id: String,
            action_type: String,
            dry_run: bool,
            approved_by: Option<String>,
            outcome_str: String,
            details: Option<String>,
        }

        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT h.id, h.incident_id, i.target, h.executed_at, h.playbook_id,
                        h.action_type, h.dry_run, h.approved_by, h.outcome, h.details
                 FROM healing_audit_log h
                 INNER JOIN incidents i ON i.id = h.incident_id
                 ORDER BY h.executed_at DESC, h.id DESC
                 LIMIT ?1",
            )
            .map_err(map_sql_err)?;
        let raw_rows = stmt
            .query_map(params![limit as i64], |r| {
                let dry_run_int: i64 = r.get(6)?;
                Ok(RawRecentAudit {
                    id: r.get(0)?,
                    incident_id: r.get(1)?,
                    target: r.get(2)?,
                    executed_at: r.get(3)?,
                    playbook_id: r.get(4)?,
                    action_type: r.get(5)?,
                    dry_run: dry_run_int != 0,
                    approved_by: r.get(7)?,
                    outcome_str: r.get(8)?,
                    details: r.get(9)?,
                })
            })
            .map_err(map_sql_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;

        raw_rows
            .into_iter()
            .map(|row| {
                Ok(RecentHealingAudit {
                    id: row.id,
                    incident_id: row.incident_id,
                    target: row.target,
                    executed_at: row.executed_at,
                    playbook_id: row.playbook_id,
                    action_type: row.action_type,
                    dry_run: row.dry_run,
                    approved_by: row.approved_by,
                    outcome: HealingOutcome::from_str(&row.outcome_str)?,
                    details: row.details,
                })
            })
            .collect()
    }

    // -------------------------------------------------------------------------
    // Approval requests (atomic single-use nonce with TTL)
    // -------------------------------------------------------------------------

    pub fn create_approval_request(&self, req: &ApprovalRequest) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO approval_requests
                (nonce, incident_id, playbook_id, pattern_hash, created_at, expires_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                req.nonce,
                req.incident_id,
                req.playbook_id,
                req.pattern_hash,
                req.created_at,
                req.expires_at,
                req.status.as_str(),
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn get_approval_request(&self, nonce: &str) -> Result<Option<ApprovalRequest>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT nonce, incident_id, playbook_id, pattern_hash, created_at, expires_at, status
                 FROM approval_requests WHERE nonce = ?1",
                params![nonce],
                map_approval_row,
            )
            .optional()
            .map_err(map_sql_err)?;
        row.transpose()
    }

    pub fn get_pending_approval_for_incident(
        &self,
        incident_id: &str,
    ) -> Result<Option<ApprovalRequest>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT nonce, incident_id, playbook_id, pattern_hash, created_at, expires_at, status
                 FROM approval_requests
                 WHERE incident_id = ?1 AND status = 'pending'
                 ORDER BY created_at DESC
                 LIMIT 1",
                params![incident_id],
                map_approval_row,
            )
            .optional()
            .map_err(map_sql_err)?;
        row.transpose()
    }

    pub fn claim_approval_request(
        &self,
        nonce: &str,
        new_status: ApprovalStatus,
        now_secs: i64,
    ) -> Result<ClaimOutcome> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(map_sql_err)?;

        let existing = tx
            .query_row(
                "SELECT nonce, incident_id, playbook_id, pattern_hash, created_at, expires_at, status
                 FROM approval_requests WHERE nonce = ?1",
                params![nonce],
                map_approval_row,
            )
            .optional()
            .map_err(map_sql_err)?
            .transpose()?;

        let Some(mut req) = existing else {
            tx.commit().map_err(map_sql_err)?;
            return Ok(ClaimOutcome::NotFound);
        };

        if req.status != ApprovalStatus::Pending {
            let prev = req.status;
            tx.commit().map_err(map_sql_err)?;
            return Ok(ClaimOutcome::AlreadyUsed(prev));
        }

        if now_secs >= req.expires_at {
            tx.execute(
                "UPDATE approval_requests SET status = 'expired' WHERE nonce = ?1 AND status = 'pending'",
                params![nonce],
            )
            .map_err(map_sql_err)?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(ClaimOutcome::Expired);
        }

        let updated = tx
            .execute(
                "UPDATE approval_requests
                 SET status = ?1
                 WHERE nonce = ?2 AND status = 'pending' AND expires_at > ?3",
                params![new_status.as_str(), nonce, now_secs],
            )
            .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;

        if updated == 1 {
            req.status = new_status;
            Ok(ClaimOutcome::Claimed(req))
        } else {
            Ok(ClaimOutcome::AlreadyUsed(req.status))
        }
    }

    pub fn expire_pending_approvals(&self, now_secs: i64) -> Result<Vec<ApprovalRequest>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        let expired: Vec<ApprovalRequest> = {
            let mut stmt = tx
                .prepare(
                    "SELECT nonce, incident_id, playbook_id, pattern_hash, created_at, expires_at, status
                     FROM approval_requests
                     WHERE status = 'pending' AND expires_at <= ?1",
                )
                .map_err(map_sql_err)?;
            let mapped = stmt
                .query_map(params![now_secs], map_approval_row)
                .map_err(map_sql_err)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_sql_err)?;
            mapped.into_iter().collect::<Result<Vec<_>>>()?
        };

        if !expired.is_empty() {
            tx.execute(
                "UPDATE approval_requests SET status = 'expired'
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![now_secs],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(expired)
    }

    // -------------------------------------------------------------------------
    // Retention pruning & stats
    // -------------------------------------------------------------------------

    pub fn prune_old_data(
        &self,
        now_secs: i64,
        metric_retention_hours: u64,
        incident_retention_days: u64,
    ) -> Result<PruneStats> {
        let metric_cutoff = now_secs.saturating_sub((metric_retention_hours as i64) * 3_600);
        let incident_cutoff = now_secs.saturating_sub((incident_retention_days as i64) * 86_400);

        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(map_sql_err)?;

        let metrics_deleted = tx
            .execute(
                "DELETE FROM metric_samples WHERE ts < ?1",
                params![metric_cutoff],
            )
            .map_err(map_sql_err)?;

        let incidents_deleted = tx
            .execute(
                "DELETE FROM incidents WHERE state = 'resolved' AND updated_at < ?1",
                params![incident_cutoff],
            )
            .map_err(map_sql_err)?;

        let snoozes_deleted = tx
            .execute(
                "DELETE FROM active_snoozes WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(map_sql_err)?;

        let suppressions_deleted = tx
            .execute(
                "DELETE FROM suppressed_patterns WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now_secs],
            )
            .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;

        Ok(PruneStats {
            metrics_deleted,
            incidents_deleted,
            snoozes_deleted,
            suppressions_deleted,
        })
    }

    pub fn summary_stats(&self, now_secs: i64) -> Result<StoreStats> {
        let conn = self.lock()?;
        let templates_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM log_templates", [], |r| r.get(0))
            .map_err(map_sql_err)?;
        let active_incidents_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM incidents WHERE state != 'resolved'",
                [],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        let total_incidents_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM incidents", [], |r| r.get(0))
            .map_err(map_sql_err)?;
        let suppressed_patterns_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM suppressed_patterns WHERE expires_at IS NULL OR expires_at > ?1",
                params![now_secs],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        let active_snoozes_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM active_snoozes WHERE expires_at > ?1",
                params![now_secs],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        let metric_samples_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM metric_samples", [], |r| r.get(0))
            .map_err(map_sql_err)?;

        Ok(StoreStats {
            templates_count: templates_count as u64,
            active_incidents_count: active_incidents_count as u64,
            total_incidents_count: total_incidents_count as u64,
            suppressed_patterns_count: suppressed_patterns_count as u64,
            active_snoozes_count: active_snoozes_count as u64,
            metric_samples_count: metric_samples_count as u64,
        })
    }
}

fn map_log_template_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LogTemplateRecord> {
    Ok(LogTemplateRecord {
        id: r.get(0)?,
        source: r.get(1)?,
        template_hash: r.get(2)?,
        template_text: r.get(3)?,
        first_seen: r.get(4)?,
        last_seen: r.get(5)?,
        total_count: r.get::<_, i64>(6)? as u64,
        ewma_rate: r.get(7)?,
        ewma_var: r.get(8)?,
    })
}

fn map_incident_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Incident>> {
    let id: String = r.get(0)?;
    let created_at: i64 = r.get(1)?;
    let updated_at: i64 = r.get(2)?;
    let target: String = r.get(3)?;
    let detector_str: String = r.get(4)?;
    let severity_str: String = r.get(5)?;
    let state_str: String = r.get(6)?;
    let summary: String = r.get(7)?;
    let pattern_hash: String = r.get(8)?;
    let anomaly_score: f64 = r.get(9)?;
    let playbook_id: Option<String> = r.get(10)?;
    let retry_count: i64 = r.get(11)?;

    Ok((|| {
        Ok(Incident {
            id,
            created_at,
            updated_at,
            target,
            detector: DetectorKind::from_str(&detector_str)?,
            severity: IncidentSeverity::from_str(&severity_str)?,
            state: IncidentState::from_str(&state_str)?,
            summary,
            pattern_hash,
            anomaly_score,
            playbook_id,
            retry_count: retry_count as u32,
        })
    })())
}

fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<ApprovalRequest>> {
    let nonce: String = r.get(0)?;
    let incident_id: String = r.get(1)?;
    let playbook_id: String = r.get(2)?;
    let pattern_hash: String = r.get(3)?;
    let created_at: i64 = r.get(4)?;
    let expires_at: i64 = r.get(5)?;
    let status_str: String = r.get(6)?;

    Ok((|| {
        Ok(ApprovalRequest {
            nonce,
            incident_id,
            playbook_id,
            pattern_hash,
            created_at,
            expires_at,
            status: ApprovalStatus::from_str(&status_str)?,
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn wal_concurrent_reader_and_writer_work_without_lock_errors() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("aegisd.db");

        let writer = AegisStore::open(&db_path).unwrap();
        let reader = AegisStore::open_readonly(&db_path).unwrap();

        writer
            .upsert_file_offset("/var/log/app.log", 42, 1024, 1_700_000_000)
            .unwrap();
        let off = reader.get_file_offset("/var/log/app.log").unwrap().unwrap();
        assert_eq!(off.inode, 42);
        assert_eq!(off.byte_offset, 1024);
    }

    #[test]
    fn fts5_template_search_tracks_inserts_and_updates() {
        let store = AegisStore::open_in_memory().unwrap();
        store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "nginx".into(),
                template_hash: "h1".into(),
                template_text: "upstream timed out connecting to <IP>".into(),
                first_seen: 100,
                last_seen: 100,
                total_count: 5,
                ewma_rate: 1.0,
                ewma_var: 0.1,
            })
            .unwrap();
        store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "api".into(),
                template_hash: "h2".into(),
                template_text: "database connection pool exhausted".into(),
                first_seen: 100,
                last_seen: 110,
                total_count: 12,
                ewma_rate: 2.0,
                ewma_var: 0.2,
            })
            .unwrap();

        let hits = store
            .search_log_templates_fts("connection pool", 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].template_hash, "h2");

        // Update template_text and verify FTS5 trigger re-indexes it.
        store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "api".into(),
                template_hash: "h2".into(),
                template_text: "redis deadlock timeout reached".into(),
                first_seen: 100,
                last_seen: 120,
                total_count: 15,
                ewma_rate: 2.5,
                ewma_var: 0.3,
            })
            .unwrap();

        assert!(
            store
                .search_log_templates_fts("connection pool", 10)
                .unwrap()
                .is_empty()
        );
        let updated_hits = store.search_log_templates_fts("deadlock", 10).unwrap();
        assert_eq!(updated_hits.len(), 1);
        assert_eq!(updated_hits[0].total_count, 15);
    }

    #[test]
    fn approval_nonce_is_single_use_and_respects_ttl() {
        let store = AegisStore::open_in_memory().unwrap();
        let incident = Incident {
            id: Incident::new_id(),
            created_at: 1_000,
            updated_at: 1_000,
            target: "postgres".into(),
            detector: DetectorKind::HttpProbeFailed,
            severity: IncidentSeverity::High,
            state: IncidentState::AwaitingApproval,
            summary: "healthcheck failed".into(),
            pattern_hash: "ph-1".into(),
            anomaly_score: 10.0,
            playbook_id: Some("restart-pg".into()),
            retry_count: 0,
        };
        store.insert_incident(&incident).unwrap();

        let req = ApprovalRequest {
            nonce: "nonce-1".into(),
            incident_id: incident.id.clone(),
            playbook_id: "restart-pg".into(),
            pattern_hash: "ph-1".into(),
            created_at: 1_000,
            expires_at: 1_600,
            status: ApprovalStatus::Pending,
        };
        store.create_approval_request(&req).unwrap();

        // First claim before expiry succeeds.
        let outcome = store
            .claim_approval_request("nonce-1", ApprovalStatus::Approved, 1_200)
            .unwrap();
        assert!(matches!(outcome, ClaimOutcome::Claimed(_)));

        // Second claim fails as already used.
        let second = store
            .claim_approval_request("nonce-1", ApprovalStatus::Approved, 1_201)
            .unwrap();
        assert_eq!(second, ClaimOutcome::AlreadyUsed(ApprovalStatus::Approved));

        // Expired nonce fails cleanly.
        let req2 = ApprovalRequest {
            nonce: "nonce-2".into(),
            incident_id: incident.id,
            playbook_id: "restart-pg".into(),
            pattern_hash: "ph-1".into(),
            created_at: 1_000,
            expires_at: 1_600,
            status: ApprovalStatus::Pending,
        };
        store.create_approval_request(&req2).unwrap();
        let expired = store
            .claim_approval_request("nonce-2", ApprovalStatus::Approved, 1_600)
            .unwrap();
        assert_eq!(expired, ClaimOutcome::Expired);
    }

    #[test]
    fn retention_pruner_cleans_old_metrics_and_resolved_incidents() {
        let store = AegisStore::open_in_memory().unwrap();
        let now = 10_000_000;

        store
            .insert_metric_batch(&[
                MetricSample {
                    timestamp_secs: now - 100 * 3_600,
                    target: "host".into(),
                    metric_name: "cpu".into(),
                    value: 10.0,
                },
                MetricSample {
                    timestamp_secs: now - 10,
                    target: "host".into(),
                    metric_name: "cpu".into(),
                    value: 20.0,
                },
            ])
            .unwrap();

        let old_resolved = Incident {
            id: "inc-old".into(),
            created_at: now - 40 * 86_400,
            updated_at: now - 35 * 86_400,
            target: "api".into(),
            detector: DetectorKind::LogBurst,
            severity: IncidentSeverity::Medium,
            state: IncidentState::Resolved,
            summary: "old".into(),
            pattern_hash: "p".into(),
            anomaly_score: 5.0,
            playbook_id: None,
            retry_count: 0,
        };
        store.insert_incident(&old_resolved).unwrap();
        store
            .insert_forensic_snapshot(&ForensicBundle {
                incident_id: "inc-old".into(),
                captured_at: old_resolved.created_at,
                recent_logs: vec!["line".into()],
                process_snapshot: json!({}),
                metric_context: json!({}),
                docker_inspect: None,
                ai_explanation: None,
            })
            .unwrap();

        store
            .add_snooze("api", Some("deploy"), now - 500, now - 10)
            .unwrap();
        store
            .add_suppressed_pattern("api", "log_novelty", "p1", None, now - 500, Some(now - 5))
            .unwrap();

        let pruned = store.prune_old_data(now, 72, 30).unwrap();
        assert_eq!(pruned.metrics_deleted, 1);
        assert_eq!(pruned.incidents_deleted, 1);
        assert_eq!(pruned.snoozes_deleted, 1);
        assert_eq!(pruned.suppressions_deleted, 1);
        assert!(store.get_forensic_snapshot("inc-old").unwrap().is_none());
    }
}
