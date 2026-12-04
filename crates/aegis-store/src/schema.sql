PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS file_offsets (
    path TEXT PRIMARY KEY,
    inode INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS log_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    template_hash TEXT NOT NULL,
    template_text TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    total_count INTEGER NOT NULL DEFAULT 1,
    ewma_rate REAL NOT NULL DEFAULT 0.0,
    ewma_var REAL NOT NULL DEFAULT 0.0,
    UNIQUE(source, template_hash)
);

CREATE VIRTUAL TABLE IF NOT EXISTS log_templates_fts USING fts5(
    template_text,
    content='log_templates',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS log_templates_ai AFTER INSERT ON log_templates BEGIN
    INSERT INTO log_templates_fts(rowid, template_text)
    VALUES (new.id, new.template_text);
END;

CREATE TRIGGER IF NOT EXISTS log_templates_ad AFTER DELETE ON log_templates BEGIN
    INSERT INTO log_templates_fts(log_templates_fts, rowid, template_text)
    VALUES ('delete', old.id, old.template_text);
END;

CREATE TRIGGER IF NOT EXISTS log_templates_au AFTER UPDATE OF template_text ON log_templates BEGIN
    INSERT INTO log_templates_fts(log_templates_fts, rowid, template_text)
    VALUES ('delete', old.id, old.template_text);
    INSERT INTO log_templates_fts(rowid, template_text)
    VALUES (new.id, new.template_text);
END;

CREATE TABLE IF NOT EXISTS suppressed_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    detector TEXT NOT NULL,
    pattern_hash TEXT NOT NULL,
    reason TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    UNIQUE(target, detector, pattern_hash)
);

CREATE INDEX IF NOT EXISTS idx_suppressed_lookup
    ON suppressed_patterns(target, detector, pattern_hash);

CREATE TABLE IF NOT EXISTS active_snoozes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    reason TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_active_snoozes_expires
    ON active_snoozes(expires_at);

CREATE TABLE IF NOT EXISTS metric_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    target TEXT NOT NULL,
    metric_name TEXT NOT NULL,
    value REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_metric_target_ts
    ON metric_samples(target, metric_name, ts);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    target TEXT NOT NULL,
    detector TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL,
    summary TEXT NOT NULL,
    pattern_hash TEXT NOT NULL,
    anomaly_score REAL NOT NULL,
    playbook_id TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_state_ts
    ON incidents(state, created_at DESC);

CREATE TABLE IF NOT EXISTS forensic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    captured_at INTEGER NOT NULL,
    recent_logs_json TEXT NOT NULL,
    process_snapshot_json TEXT NOT NULL,
    metric_context_json TEXT NOT NULL,
    docker_inspect_json TEXT,
    ai_explanation TEXT
);

CREATE INDEX IF NOT EXISTS idx_forensic_incident
    ON forensic_snapshots(incident_id);

CREATE TABLE IF NOT EXISTS healing_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    executed_at INTEGER NOT NULL,
    playbook_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    approved_by TEXT,
    outcome TEXT NOT NULL,
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_healing_audit_incident
    ON healing_audit_log(incident_id);

CREATE TABLE IF NOT EXISTS approval_requests (
    nonce TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    playbook_id TEXT NOT NULL,
    pattern_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approval_status_expires
    ON approval_requests(status, expires_at);
