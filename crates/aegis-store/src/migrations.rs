use aegis_core::{AegisError, Result};
use rusqlite::Connection;

const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Applies WAL/safety PRAGMAs and creates all tables, indices, FTS5 tables,
/// and triggers idempotently.
pub fn apply_migrations(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|e| AegisError::Storage(format!("failed to apply SQLite schema: {e}")))?;
    Ok(())
}

/// Applies read-side connection PRAGMAs without modifying schema.
pub fn configure_readonly_connection(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;")
        .map_err(|e| {
            AegisError::Storage(format!("failed to configure readonly connection: {e}"))
        })?;
    Ok(())
}
