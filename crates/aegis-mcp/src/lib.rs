#![forbid(unsafe_code)]

use std::str::FromStr;
use std::sync::Arc;

use aegis_core::{AegisError, Clock, IncidentState, Result as AegisResult, SystemClock};
use aegis_detect::ResourceForecaster;
use aegis_store::AegisStore;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::ErrorData as McpError;
use rmcp::{ServiceExt, schemars, tool, tool_router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::info;

#[derive(Clone)]
pub struct AegisMcpServer {
    node_name: String,
    store: AegisStore,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ListIncidentsParams {
    /// Optional state filter: opened, awaiting_approval, healing, cooldown, escalated, resolved
    pub state: Option<String>,
    /// Optional target name filter (e.g. container or mount name)
    pub target: Option<String>,
    /// Maximum incidents to return (default: 20, max: 100)
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetForensicBundleParams {
    /// Incident ID (UUID v7) to inspect
    pub incident_id: String,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct SearchLogTemplatesParams {
    /// Full-text search query over learned Drain templates (empty lists top templates)
    pub query: String,
    /// Maximum templates to return (default: 20, max: 100)
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetMetricTrendsParams {
    /// Target name (e.g. container name, node name, or mount path like '/')
    pub target: String,
    /// Metric name (e.g. container_memory_bytes, host_memory_percent, disk_used_percent)
    pub metric_name: String,
    /// Lookback window in hours (default: 6)
    pub window_hours: Option<u64>,
    /// Maximum data points to return (default: 120)
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct JsonToolOutput {
    pub data: Value,
}

impl AegisMcpServer {
    pub fn new(node_name: impl Into<String>, store: AegisStore, clock: Arc<dyn Clock>) -> Self {
        Self {
            node_name: node_name.into(),
            store,
            clock,
        }
    }

    pub fn list_incidents_impl(
        &self,
        params: ListIncidentsParams,
    ) -> std::result::Result<Value, McpError> {
        let state_filter = match params.state.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(
                IncidentState::from_str(s)
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?,
            ),
            _ => None,
        };
        let limit = params.limit.unwrap_or(20).clamp(1, 100);
        let incidents = self
            .store
            .list_incidents(state_filter, params.target.as_deref(), limit)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(json!({
            "node": self.node_name,
            "count": incidents.len(),
            "incidents": incidents,
        }))
    }

    pub fn get_forensic_bundle_impl(
        &self,
        params: GetForensicBundleParams,
    ) -> std::result::Result<Value, McpError> {
        let incident = self
            .store
            .get_incident(&params.incident_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?
            .ok_or_else(|| {
                McpError::invalid_params(
                    format!("incident '{}' not found", params.incident_id),
                    None,
                )
            })?;
        let bundle = self
            .store
            .get_forensic_snapshot(&params.incident_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let audits = self
            .store
            .list_healing_audit(&params.incident_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(json!({
            "node": self.node_name,
            "incident": incident,
            "forensic_bundle": bundle,
            "healing_audit_log": audits,
        }))
    }

    pub fn search_log_templates_impl(
        &self,
        params: SearchLogTemplatesParams,
    ) -> std::result::Result<Value, McpError> {
        let limit = params.limit.unwrap_or(20).clamp(1, 100);
        let templates = self
            .store
            .search_log_templates_fts(&params.query, limit)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(json!({
            "node": self.node_name,
            "query": params.query,
            "count": templates.len(),
            "templates": templates,
        }))
    }

    pub fn get_metric_trends_impl(
        &self,
        params: GetMetricTrendsParams,
    ) -> std::result::Result<Value, McpError> {
        let now = self.clock.now_unix_secs();
        let window_hours = params.window_hours.unwrap_or(6).clamp(1, 168);
        let since = now.saturating_sub((window_hours as i64) * 3_600);
        let limit = params.limit.unwrap_or(120).clamp(1, 500);

        let samples = self
            .store
            .get_metric_series(&params.target, &params.metric_name, since, limit)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let min_val = samples.iter().map(|s| s.value).reduce(f64::min);
        let max_val = samples.iter().map(|s| s.value).reduce(f64::max);
        let latest_val = samples.last().map(|s| s.value);

        let pts: Vec<(i64, f64)> = samples
            .iter()
            .map(|s| (s.timestamp_secs, s.value))
            .collect();
        let capacity_hint = if params.metric_name.ends_with("_percent") {
            100.0
        } else {
            max_val.unwrap_or(1.0) * 1.25
        };
        let forecast = ResourceForecaster::forecast_points(&pts, capacity_hint);

        Ok(json!({
            "node": self.node_name,
            "target": params.target,
            "metric_name": params.metric_name,
            "sample_count": samples.len(),
            "min": min_val,
            "max": max_val,
            "latest": latest_val,
            "trend": forecast.map(|f| json!({
                "slope_per_sec": f.slope_per_sec,
                "r_squared": f.r_squared,
                "estimated_eta_hours": f.eta_hours,
            })),
            "samples": samples,
        }))
    }
}

#[tool_router(server_handler)]
impl AegisMcpServer {
    /// Read-only list of recorded incidents with optional state and target filters.
    #[tool(
        name = "list_incidents",
        description = "List recent aegisd incidents (read-only), optionally filtered by state or target."
    )]
    fn list_incidents(
        &self,
        Parameters(params): Parameters<ListIncidentsParams>,
    ) -> std::result::Result<Json<JsonToolOutput>, McpError> {
        let data = self.list_incidents_impl(params)?;
        Ok(Json(JsonToolOutput { data }))
    }

    /// Read-only forensic bundle retrieval (redacted logs, process snapshot, metrics, audit log).
    #[tool(
        name = "get_forensic_bundle",
        description = "Fetch the complete redacted Forensic Bundle and healing audit log for an incident ID."
    )]
    fn get_forensic_bundle(
        &self,
        Parameters(params): Parameters<GetForensicBundleParams>,
    ) -> std::result::Result<Json<JsonToolOutput>, McpError> {
        let data = self.get_forensic_bundle_impl(params)?;
        Ok(Json(JsonToolOutput { data }))
    }

    /// Read-only full-text search across Drain learned log templates using SQLite FTS5.
    #[tool(
        name = "search_log_templates",
        description = "Full-text search learned Drain log templates using SQLite FTS5."
    )]
    fn search_log_templates(
        &self,
        Parameters(params): Parameters<SearchLogTemplatesParams>,
    ) -> std::result::Result<Json<JsonToolOutput>, McpError> {
        let data = self.search_log_templates_impl(params)?;
        Ok(Json(JsonToolOutput { data }))
    }

    /// Read-only metric trend query returning time-series points and Theil-Sen trend slope.
    #[tool(
        name = "get_metric_trends",
        description = "Retrieve recent metric samples and computed Theil-Sen trend slope for a target and metric."
    )]
    fn get_metric_trends(
        &self,
        Parameters(params): Parameters<GetMetricTrendsParams>,
    ) -> std::result::Result<Json<JsonToolOutput>, McpError> {
        let data = self.get_metric_trends_impl(params)?;
        Ok(Json(JsonToolOutput { data }))
    }
}

/// Runs the read-only MCP server over stdio until EOF.
pub async fn serve_stdio(node_name: String, db_path: &std::path::Path) -> AegisResult<()> {
    let store = if db_path.exists() {
        AegisStore::open_readonly(db_path)?
    } else {
        AegisStore::open(db_path)?
    };
    let server = AegisMcpServer::new(node_name, store, Arc::new(SystemClock));
    info!("starting read-only aegis-mcp stdio server");
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| AegisError::Config(format!("MCP server initialization failed: {e}")))?;
    running
        .waiting()
        .await
        .map_err(|e| AegisError::Config(format!("MCP server runtime error: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use aegis_core::{
        DetectorKind, ForensicBundle, Incident, IncidentSeverity, IncidentState, MetricSample,
        MockClock,
    };
    use aegis_store::LogTemplateRecord;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    #[tokio::test]
    async fn mcp_server_serves_all_four_readonly_tools_over_jsonrpc_transport() {
        let store = AegisStore::open_in_memory().unwrap();
        let clock = Arc::new(MockClock::new(1_700_000_000));

        store
            .insert_incident(&Incident {
                id: "inc-mcp-1".into(),
                created_at: 1_700_000_000,
                updated_at: 1_700_000_005,
                target: "postgres".into(),
                detector: DetectorKind::HttpProbeFailed,
                severity: IncidentSeverity::High,
                state: IncidentState::AwaitingApproval,
                summary: "health probe timed out".into(),
                pattern_hash: "ph-mcp".into(),
                anomaly_score: 9.0,
                playbook_id: Some("restart-pg".into()),
                retry_count: 0,
            })
            .unwrap();
        store
            .insert_forensic_snapshot(&ForensicBundle {
                incident_id: "inc-mcp-1".into(),
                captured_at: 1_700_000_001,
                recent_logs: vec!["ERROR deadlock detected auth=[REDACTED]".into()],
                process_snapshot: json!({"load_1m": 1.2}),
                metric_context: json!({"http_probe_ok": 0.0}),
                docker_inspect: None,
                ai_explanation: None,
            })
            .unwrap();
        store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "docker:postgres".into(),
                template_hash: "th-1".into(),
                template_text: "deadlock detected on relation <NUM>".into(),
                first_seen: 1_700_000_000,
                last_seen: 1_700_000_000,
                total_count: 4,
                ewma_rate: 0.4,
                ewma_var: 0.1,
            })
            .unwrap();
        for i in 0..8 {
            store
                .insert_metric_sample(&MetricSample {
                    timestamp_secs: 1_700_000_000 - (8 - i) * 10,
                    target: "postgres".into(),
                    metric_name: "container_memory_percent".into(),
                    value: 50.0 + (i as f64) * 3.0,
                })
                .unwrap();
        }

        let server = AegisMcpServer::new("vps-mcp", store, clock);

        // Drive the real rmcp server over an in-memory duplex stream with JSON-RPC 2.0 frames.
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server_task = tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });

        let (read_half, mut write_half) = tokio::io::split(client_io);
        let mut lines = BufReader::new(read_half).lines();

        // 1. Initialize handshake.
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1" }
            }
        });
        write_half
            .write_all(format!("{init_req}\n").as_bytes())
            .await
            .unwrap();
        let init_resp: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert!(init_resp["result"]["capabilities"]["tools"].is_object());

        // Send initialized notification.
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        write_half
            .write_all(format!("{notif}\n").as_bytes())
            .await
            .unwrap();

        // 2. Verify tools/list returns all 4 read-only tools.
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        write_half
            .write_all(format!("{list_req}\n").as_bytes())
            .await
            .unwrap();
        let list_resp: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let tool_names: Vec<&str> = list_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(tool_names.contains(&"list_incidents"));
        assert!(tool_names.contains(&"get_forensic_bundle"));
        assert!(tool_names.contains(&"search_log_templates"));
        assert!(tool_names.contains(&"get_metric_trends"));
        assert_eq!(tool_names.len(), 4);

        // 3. Call get_forensic_bundle for our real incident.
        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_forensic_bundle",
                "arguments": { "incident_id": "inc-mcp-1" }
            }
        });
        write_half
            .write_all(format!("{call_req}\n").as_bytes())
            .await
            .unwrap();
        let call_resp: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let serialized = call_resp.to_string();
        assert!(serialized.contains("deadlock detected auth=[REDACTED]"));

        // 4. Call search_log_templates via FTS5.
        let fts_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "search_log_templates",
                "arguments": { "query": "deadlock" }
            }
        });
        write_half
            .write_all(format!("{fts_req}\n").as_bytes())
            .await
            .unwrap();
        let fts_resp: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(
            fts_resp
                .to_string()
                .contains("deadlock detected on relation")
        );

        // 5. Call get_metric_trends and check slope computation.
        let trend_req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "get_metric_trends",
                "arguments": {
                    "target": "postgres",
                    "metric_name": "container_memory_percent",
                    "window_hours": 6
                }
            }
        });
        write_half
            .write_all(format!("{trend_req}\n").as_bytes())
            .await
            .unwrap();
        let trend_resp: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(trend_resp.to_string().contains("slope_per_sec"));

        write_half.shutdown().await.unwrap();
        drop(write_half);
        drop(lines);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server_task).await;
    }
}
